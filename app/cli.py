"""Zero-server deterministic CLI.

* ``blast-radius check <target>`` - analyze IaC and enforce CI gates (optionally
  emitting SARIF and a PR Security & FinOps Markdown brief).
* ``blast-radius export-rego`` - export catalog OPA/Rego policies for Conftest.
* ``blast-radius mcp`` - serve the read-only MCP tools over stdio.

Exit codes:

* ``0`` - analysis succeeded and every configured CI gate passed.
* ``1`` - analysis succeeded but one or more CI gates failed.
* ``2`` - invalid arguments, unreadable input, or an IaC parse error.
"""

import argparse
import json
import math
import sqlite3
import sys
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TextIO, cast, get_args

from app import __version__, mcp_stdio
from app.config import get_settings
from app.engine.analyzer import analyze_payload
from app.engine.brief import build_analysis_brief, build_diff_brief
from app.engine.diff import diff_analyses
from app.engine.gates import GateOutcome, GateThresholds, evaluate_gates, gates_passed
from app.engine.hybrid import analyze_hybrid
from app.engine.rego_exporter import (
    export_for_analysis,
    export_rego_bundle,
    render_stdout,
    write_bundle,
)
from app.engine.sarif import render_sarif_json
from app.engine.scenarios import UnknownScenarioError, analyze_scenario
from app.schemas import (
    AnalysisResult,
    BriefResponse,
    DiffResponse,
    GraphDiffResult,
    RegoBundle,
    RegoExportTarget,
    RequestFormat,
    SnapshotDetail,
    TerraformFormat,
)
from app.store import SnapshotStore

EXIT_OK = 0
EXIT_GATE_FAILED = 1
EXIT_USAGE = 2
PROG = "blast-radius"
FORMATS: tuple[str, ...] = get_args(RequestFormat)
TERRAFORM_FORMATS: tuple[str, ...] = get_args(TerraformFormat)
OUTPUTS: tuple[str, ...] = ("text", "json", "sarif")
REGO_TARGETS: tuple[str, ...] = get_args(RegoExportTarget)


class CliError(ValueError):
    """A user-facing error that maps to exit code ``2``."""


@dataclass(frozen=True)
class Analysis:
    """An analyzed input together with the canonical payload that produced it."""

    result: AnalysisResult
    payload: str


@dataclass(frozen=True)
class CheckReport:
    """Everything ``check`` computed, ready to be rendered."""

    head: AnalysisResult
    diff: GraphDiffResult | None
    gates: list[GateOutcome]
    snapshot: tuple[SnapshotDetail, bool] | None
    base: AnalysisResult | None = None

    @property
    def passed(self) -> bool:
        """Whether all configured gates passed."""
        return gates_passed(self.gates)


# --------------------------------------------------------------------------- #
# Argument parsing
# --------------------------------------------------------------------------- #


def _blast_score(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {raw!r}") from exc
    if not 0 <= value <= 100:
        raise argparse.ArgumentTypeError("must be between 0 and 100")
    return value


def _finite_float(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid number: {raw!r}") from exc
    if not math.isfinite(value):
        raise argparse.ArgumentTypeError("must be a finite number")
    return value


def _add_input_args(check: argparse.ArgumentParser) -> None:
    check.add_argument("target", help="IaC file or directory of .tf files")
    check.add_argument("--format", choices=FORMATS, default="auto")
    check.add_argument("--k8s", help="Kubernetes YAML analyzed alongside <target>")
    check.add_argument("--name", help="scenario label (default: target name)")
    check.add_argument("--base", help="baseline IaC file or directory to diff")
    check.add_argument("--base-k8s", help="baseline Kubernetes YAML for --base")
    check.add_argument("--base-format", choices=FORMATS, default="auto")


def _add_gate_args(check: argparse.ArgumentParser) -> None:
    check.add_argument(
        "--max-blast-score",
        type=_blast_score,
        metavar="0..100",
        help="fail when the blast radius score exceeds this value",
    )
    check.add_argument(
        "--fail-on-critical-path",
        action="store_true",
        help="fail when any critical attack path is found",
    )
    check.add_argument(
        "--max-finops-delta",
        type=_finite_float,
        metavar="USD",
        help="fail when monthly cost grows by more than USD (requires --base)",
    )


def _add_output_args(check: argparse.ArgumentParser) -> None:
    check.add_argument("--output", choices=OUTPUTS, default="text")
    check.add_argument("--sarif", metavar="PATH", help="write SARIF ('-' = stdout)")
    check.add_argument(
        "--brief",
        metavar="PATH",
        help="write the PR Security & FinOps Markdown brief ('-' = stdout)",
    )
    check.add_argument(
        "--save-snapshot", action="store_true", help="persist the head analysis"
    )
    check.add_argument("--db-path", help="SQLite snapshot database path")


def build_parser() -> argparse.ArgumentParser:
    """The ``blast-radius`` argument parser."""
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Deterministic offline IaC blast-radius and attack-path checks.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="analyze IaC and enforce CI gates")
    _add_input_args(check)
    _add_gate_args(check)
    _add_output_args(check)
    _add_export_parser(commands)
    mcp = commands.add_parser(
        "mcp", help="serve read-only MCP tools over stdio (JSON-RPC lines)"
    )
    mcp.add_argument("--db-path", help="existing SQLite snapshot database (read-only)")
    return parser


def _add_export_parser(
    commands: "argparse._SubParsersAction[argparse.ArgumentParser]",
) -> None:
    export = commands.add_parser(
        "export-rego", help="export catalog OPA/Rego policies for Conftest"
    )
    export.add_argument("--target", choices=REGO_TARGETS, default="all")
    scope = export.add_mutually_exclusive_group()
    scope.add_argument(
        "--scenario", metavar="ID", help="limit to a built-in scenario's risk flags"
    )
    scope.add_argument("--input", metavar="PATH", help="limit to an IaC file's flags")
    export.add_argument("--format", choices=FORMATS, default="auto")
    export.add_argument(
        "--output-dir", metavar="DIR", help="write *.rego modules (default: stdout)"
    )


def validate_args(args: argparse.Namespace) -> None:
    """Cross-flag validation argparse cannot express."""
    if args.max_finops_delta is not None and args.base is None:
        raise CliError("--max-finops-delta requires --base")
    if args.base_k8s is not None and args.base is None:
        raise CliError("--base-k8s requires --base")
    layers = (
        ("--format", args.format, args.k8s),
        ("--base-format", args.base_format, args.base_k8s),
    )
    for flag, fmt, k8s in layers:
        if k8s is not None and fmt not in TERRAFORM_FORMATS:
            raise CliError(f"{flag} {fmt} cannot be combined with a Kubernetes layer")


def thresholds_from(args: argparse.Namespace) -> GateThresholds:
    """Gate thresholds from parsed CLI flags."""
    return GateThresholds(
        max_blast_score=args.max_blast_score,
        fail_on_critical_path=args.fail_on_critical_path,
        max_finops_delta=args.max_finops_delta,
    )


# --------------------------------------------------------------------------- #
# Input loading & analysis
# --------------------------------------------------------------------------- #


def read_source(raw_path: str) -> str:
    """Read a file, or concatenate a directory's ``*.tf`` files in sorted order."""
    path = Path(raw_path)
    if path.is_dir():
        files = sorted(p for p in path.glob("*.tf") if p.is_file())
        if not files:
            raise CliError(f"no .tf files found in directory: {raw_path}")
        return "\n".join(f.read_text(encoding="utf-8") for f in files)
    if not path.is_file():
        raise CliError(f"input not found: {raw_path}")
    return path.read_text(encoding="utf-8")


def default_name(target: str) -> str:
    """Scenario label derived from the target directory name or file stem."""
    path = Path(target).resolve()
    return path.name if path.is_dir() else path.stem


def analyze_source(
    target: str, source_format: str, k8s: str | None, name: str
) -> Analysis:
    """Analyze one input, cross-linking a Kubernetes layer when given."""
    payload = read_source(target)
    if k8s is None:
        result = analyze_payload(payload, cast(RequestFormat, source_format), name)
        return Analysis(result, payload)
    manifests = read_source(k8s)
    tf_format = cast(TerraformFormat, source_format)
    result = analyze_hybrid(payload, manifests, name, tf_format)
    envelope = {"terraform": payload, "kubernetes": manifests}
    return Analysis(result, json.dumps(envelope, sort_keys=True))


def _snapshot(
    args: argparse.Namespace, head: Analysis
) -> tuple[SnapshotDetail, bool] | None:
    if not args.save_snapshot:
        return None
    store = SnapshotStore(args.db_path or get_settings().db_path)
    store.initialize()
    return store.save(head.result, head.payload)


def run_check(args: argparse.Namespace) -> CheckReport:
    """Analyze head (and optional base), evaluate gates, and persist if asked."""
    validate_args(args)
    name = args.name or default_name(args.target)
    head = analyze_source(args.target, args.format, args.k8s, name)
    diff = None
    base_result = None
    if args.base is not None:
        base_name = f"{name}-base"
        base = analyze_source(args.base, args.base_format, args.base_k8s, base_name)
        base_result = base.result
        diff = diff_analyses(base_result, head.result)
    gates = evaluate_gates(head.result, diff, thresholds_from(args))
    snapshot = _snapshot(args, head)
    return CheckReport(head.result, diff, gates, snapshot, base_result)


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #


def _diff_line(diff: GraphDiffResult) -> str:
    return (
        f"diff vs base       : {diff.status} (blast {diff.blast_radius_delta:+d}, "
        f"finops {diff.finops_delta_usd:+.2f} USD, "
        f"{len(diff.new_attack_paths)} new / "
        f"{len(diff.resolved_attack_paths)} resolved paths)"
    )


def _snapshot_line(snapshot: tuple[SnapshotDetail, bool]) -> str:
    detail, created = snapshot
    return f"snapshot           : {detail.id} ({'created' if created else 'existing'})"


def render_text(report: CheckReport) -> str:
    """Human-readable, deterministic summary."""
    head = report.head
    lines = [
        f"BlastRadius-IaC check: {head.scenario_name} ({head.source_format})",
        f"blast radius score : {head.blast_radius_score}/100",
        f"attack paths       : {len(head.attack_paths)}",
        f"monthly cost (USD) : {head.finops.total_monthly_cost_usd:.2f}",
    ]
    lines += [
        f"  [{p.severity}] {p.id} {p.title} ({len(p.nodes) - 1} hop(s))"
        for p in head.attack_paths
    ]
    if report.diff is not None:
        lines.append(_diff_line(report.diff))
    if report.snapshot is not None:
        lines.append(_snapshot_line(report.snapshot))
    lines += [
        f"gate {'PASS' if g.passed else 'FAIL'} {g.gate}: {g.detail}"
        for g in report.gates
    ]
    lines.append(f"result: {'PASSED' if report.passed else 'FAILED'}")
    return "\n".join(lines) + "\n"


def render_json(report: CheckReport) -> str:
    """Machine-readable JSON report (sorted keys)."""
    snapshot = None
    if report.snapshot is not None:
        snapshot = {"id": report.snapshot[0].id, "created": report.snapshot[1]}
    diff = None if report.diff is None else report.diff.model_dump(mode="json")
    document = {
        "passed": report.passed,
        "gates": [asdict(g) for g in report.gates],
        "analysis": report.head.model_dump(mode="json"),
        "diff": diff,
        "snapshot": snapshot,
    }
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def render_sarif(report: CheckReport, artifact_uri: str) -> str:
    """SARIF 2.1.0 report for ``report``."""
    return render_sarif_json(
        report.head, artifact_uri, report.diff, __version__, report.gates
    )


def write_sarif(report: CheckReport, args: argparse.Namespace, out: TextIO) -> None:
    """Honour ``--sarif PATH`` (``-`` writes to stdout)."""
    if args.sarif is None:
        return
    content = render_sarif(report, args.target)
    if args.sarif == "-":
        out.write(content)
        return
    _write_artifact(args.sarif, content)


def _write_artifact(raw_path: str, content: str) -> None:
    destination = Path(raw_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(content, encoding="utf-8")


def render_brief(report: CheckReport) -> BriefResponse:
    """PR Security & FinOps Brief: a PR diff brief with ``--base``, else single."""
    if report.diff is None or report.base is None:
        return build_analysis_brief(report.head)
    response = DiffResponse(
        base_snapshot_id=None,
        head_snapshot_id=None,
        base=report.base,
        head=report.head,
        diff=report.diff,
    )
    return build_diff_brief(response)


def write_brief(report: CheckReport, args: argparse.Namespace, out: TextIO) -> None:
    """Honour ``--brief PATH`` (``-`` writes the Markdown to stdout)."""
    if args.brief is None:
        return
    content = render_brief(report).markdown
    if args.brief == "-":
        out.write(content)
        return
    _write_artifact(args.brief, content)


def emit(report: CheckReport, args: argparse.Namespace, out: TextIO) -> None:
    """Write the selected ``--output`` plus optional ``--sarif``/``--brief``."""
    if args.output == "json":
        out.write(render_json(report))
    elif args.output == "sarif":
        out.write(render_sarif(report, args.target))
    else:
        out.write(render_text(report))
    write_sarif(report, args, out)
    write_brief(report, args, out)


# --------------------------------------------------------------------------- #
# export-rego
# --------------------------------------------------------------------------- #


def export_bundle(args: argparse.Namespace) -> RegoBundle:
    """Bundle for ``export-rego``: full catalog, a scenario, or an IaC file."""
    target = cast(RegoExportTarget, args.target)
    if args.scenario is not None:
        try:
            return export_for_analysis(analyze_scenario(args.scenario), target)
        except UnknownScenarioError as exc:
            raise CliError(f"unknown scenario: {args.scenario}") from exc
    if args.input is not None:
        name = default_name(args.input)
        payload = read_source(args.input)
        result = analyze_payload(payload, cast(RequestFormat, args.format), name)
        return export_for_analysis(result, target)
    return export_rego_bundle(target)


def run_export(args: argparse.Namespace) -> int:
    """Write the bundle to ``--output-dir`` (one file per module) or stdout."""
    bundle = export_bundle(args)
    if not bundle.files:
        print(f"{PROG}: warning: no policy rules match this scope", file=sys.stderr)
        return EXIT_OK
    if args.output_dir is None:
        sys.stdout.write(render_stdout(bundle))
        return EXIT_OK
    for path in write_bundle(bundle, Path(args.output_dir)):
        sys.stdout.write(f"wrote {path}\n")
    return EXIT_OK


# --------------------------------------------------------------------------- #
# Entrypoint
# --------------------------------------------------------------------------- #


def _check(args: argparse.Namespace) -> int:
    report = run_check(args)
    emit(report, args, sys.stdout)
    return EXIT_OK if report.passed else EXIT_GATE_FAILED


def run_mcp(args: argparse.Namespace) -> int:
    """Serve the embedded read-only MCP server over stdio until EOF."""
    return mcp_stdio.run(args.db_path)


COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "check": _check,
    "export-rego": run_export,
    "mcp": run_mcp,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a deterministic exit code."""
    args = build_parser().parse_args(argv)
    command = COMMANDS[args.command]
    try:
        return command(args)
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
