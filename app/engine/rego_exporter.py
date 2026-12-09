"""Deterministic OPA/Rego v1 Conftest policy bundles from the remediation catalog.

A bundle has up to three modules, one per evaluation mode:

* ``terraform.rego`` (``blastradius.terraform``) - ``terraform show -json`` plans.
* ``kubernetes.rego`` (``blastradius.kubernetes``) - one manifest document at a
  time (the Conftest default, multi-document YAML is split per document).
* ``kubernetes_combined.rego`` (``blastradius.kubernetes.combined``) -
  cross-document rules such as NetworkPolicy coverage, which need
  ``conftest test --combine`` so that ``input`` is the list of all documents.

Bundles are scoped to every catalog rule or to the risk flags of a single
analysis, and the same inputs always produce byte-identical output.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from app.engine.catalog import (
    REMEDIATIONS_FILE,
    RegoRule,
    RegoTarget,
    RemediationCatalog,
    load_remediations,
)
from app.engine.graph import node_flags
from app.schemas import (
    AnalysisResult,
    RegoBundle,
    RegoExportTarget,
    RegoInputMode,
    RegoModuleName,
    RegoPolicyFile,
)

POLICY_DIR_PLACEHOLDER = "<policy-dir>"
CATALOG_INDENT = 2


@dataclass(frozen=True)
class ModuleSpec:
    """Static layout of one bundle module."""

    filename: RegoModuleName
    package: str
    target: RegoTarget
    input_mode: RegoInputMode
    inputs: str


MODULES: tuple[ModuleSpec, ...] = (
    ModuleSpec(
        "terraform.rego",
        "blastradius.terraform",
        "terraform",
        "document",
        "plan.json",
    ),
    ModuleSpec(
        "kubernetes.rego",
        "blastradius.kubernetes",
        "kubernetes",
        "document",
        "manifests/",
    ),
    ModuleSpec(
        "kubernetes_combined.rego",
        "blastradius.kubernetes.combined",
        "kubernetes",
        "combined",
        "manifests/",
    ),
)


def conftest_command(spec: ModuleSpec) -> str:
    """The Conftest invocation that evaluates ``spec`` against its inputs."""
    combine = " --combine" if spec.input_mode == "combined" else ""
    return (
        f"conftest test{combine} --policy {POLICY_DIR_PLACEHOLDER} "
        f"--namespace {spec.package} {spec.inputs}"
    )


def analysis_flags(result: AnalysisResult) -> set[str]:
    """Every risk flag raised on any node of an analysis."""
    return {flag for node in result.nodes for flag in node_flags(node)}


def _wants(target: RegoExportTarget, spec: ModuleSpec) -> bool:
    return target in ("all", spec.target)


def canonical_indent(source: str) -> str:
    """Re-indent catalog rules (2 spaces per level) with tabs, as ``opa fmt`` does."""
    lines = []
    for line in source.split("\n"):
        stripped = line.lstrip(" ")
        depth = (len(line) - len(stripped)) // CATALOG_INDENT
        lines.append("\t" * depth + stripped)
    return "\n".join(lines)


def render_module(
    spec: ModuleSpec, rules: list[tuple[str, RegoRule]], version: str
) -> str:
    """Assemble a complete, ``opa fmt``-canonical Rego v1 module for ``spec``."""
    header = [
        f"# BlastRadius-IaC policy bundle ({REMEDIATIONS_FILE} v{version}).",
        "# Generated file: edit the catalog, not this module.",
        f"# Evaluate: {conftest_command(spec)}",
        f"# Rules: {', '.join(rule_id for rule_id, _ in rules)}",
    ]
    body = "\n\n".join(canonical_indent(rule.source) for _, rule in rules)
    return "\n".join(
        [*header, f"package {spec.package}", "", "import rego.v1", "", body, ""]
    )


def _module_rules(
    catalog: RemediationCatalog, rule_ids: list[str], spec: ModuleSpec
) -> list[tuple[str, RegoRule]]:
    selected = ((rule_id, catalog.rego_rules[rule_id]) for rule_id in rule_ids)
    return [
        (rule_id, rule)
        for rule_id, rule in selected
        if rule.target == spec.target and rule.input == spec.input_mode
    ]


def export_rego_bundle(
    target: RegoExportTarget = "all",
    flags: Iterable[str] | None = None,
    scenario_id: str | None = None,
    catalog: RemediationCatalog | None = None,
) -> RegoBundle:
    """Build the bundle for ``target``, optionally limited to ``flags``.

    Modules without any matching rule are omitted, so a scoped export only
    contains policies relevant to the flags actually present.
    """
    source = catalog if catalog is not None else load_remediations()
    rule_ids = source.rule_ids_for(None if flags is None else sorted(flags))
    files: list[RegoPolicyFile] = []
    for spec in MODULES:
        rules = _module_rules(source, rule_ids, spec) if _wants(target, spec) else []
        if not rules:
            continue
        files.append(
            RegoPolicyFile(
                filename=spec.filename,
                package=spec.package,
                input_mode=spec.input_mode,
                rule_ids=[rule_id for rule_id, _ in rules],
                conftest_command=conftest_command(spec),
                content=render_module(spec, rules, source.version),
            )
        )
    return RegoBundle(
        target=target,
        scenario_id=scenario_id,
        catalog_version=source.version,
        files=files,
    )


def export_for_analysis(
    result: AnalysisResult, target: RegoExportTarget = "all"
) -> RegoBundle:
    """Bundle scoped to the risk flags of a single analysis."""
    return export_rego_bundle(target, analysis_flags(result), result.scenario_name)


def write_bundle(bundle: RegoBundle, output_dir: Path) -> list[Path]:
    """Write every module of ``bundle`` into ``output_dir`` (created if needed)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for policy in bundle.files:
        path = output_dir / policy.filename
        path.write_text(policy.content, encoding="utf-8")
        written.append(path)
    return written


def render_stdout(bundle: RegoBundle) -> str:
    """Concatenate modules with file banners for terminal or pipe output."""
    return "\n".join(
        f"# ---- {policy.filename} ----\n{policy.content}" for policy in bundle.files
    )
