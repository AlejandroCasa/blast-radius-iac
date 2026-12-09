"""Copy-pasteable remediation snippets (Terraform HCL, OPA/Rego, Kubernetes YAML).

Every risk flag emitted by the parsers maps to a ``Remediation`` triple loaded
from the versioned ``app/catalogs/remediations.yaml`` catalog. Snippets are
``string.Template`` strings rendered with the offending node's metadata
(``$address``, ``$tf_name``, ``$name``, ``$namespace``).
"""

from dataclasses import dataclass
from string import Template

from app.engine.catalog import RemediationCatalog, load_remediations
from app.engine.graph import node_flags
from app.schemas import GraphNode


@dataclass(frozen=True)
class Remediation:
    """Remediation snippets for a single risk flag."""

    terraform: str = ""
    rego: str = ""
    k8s: str = ""


def build_remediations(catalog: RemediationCatalog) -> dict[str, Remediation]:
    """Resolve every flag's named template references into snippet text."""
    resolved: dict[str, Remediation] = {}
    for flag, refs in catalog.flags.items():
        rego = catalog.rego_rules[refs.rego].source if refs.rego else ""
        resolved[flag] = Remediation(
            terraform=catalog.terraform_templates.get(refs.terraform or "", ""),
            rego=rego,
            k8s=catalog.k8s_templates.get(refs.k8s or "", ""),
        )
    return resolved


_CATALOG = load_remediations()

REMEDIATIONS: dict[str, Remediation] = build_remediations(_CATALOG)
TF_K8S_BRIDGE: str = _CATALOG.tf_k8s_bridge
K8S_NOT_APPLICABLE: str = _CATALOG.k8s_not_applicable
REGO_FALLBACK: str = _CATALOG.rego_fallback


@dataclass(frozen=True)
class PathRemediation:
    """Rendered remediation bundle for a full attack path."""

    terraform: str
    rego: str
    k8s: str


def _context(node: GraphNode) -> dict[str, str]:
    meta = node.metadata
    return {
        "address": str(meta.get("address", node.id)),
        "tf_name": str(meta.get("tf_name", "this")),
        "name": str(meta.get("name", node.label)),
        "namespace": str(meta.get("namespace", "default")),
    }


def _append_unique(bucket: list[str], text: str) -> None:
    if text and text not in bucket:
        bucket.append(text)


def _rego_module(rules: list[str], kubernetes: bool) -> str:
    package = "kubernetes" if kubernetes else "terraform"
    body = "\n\n".join(rules or [REGO_FALLBACK])
    return f"package blastradius.{package}\n\nimport rego.v1\n\n{body}\n"


def remediation_for_path(nodes: list[GraphNode]) -> PathRemediation:
    """Render de-duplicated Terraform, OPA/Rego, and Kubernetes fixes for a path."""
    terraform: list[str] = []
    rego: list[str] = []
    k8s: list[str] = []
    for node in nodes:
        context = _context(node)
        for code in node_flags(node):
            fix = REMEDIATIONS.get(code, Remediation())
            _append_unique(terraform, Template(fix.terraform).safe_substitute(context))
            _append_unique(rego, fix.rego)
            _append_unique(k8s, Template(fix.k8s).safe_substitute(context))
    kubernetes = any(node.provider == "kubernetes" for node in nodes)
    if not terraform:
        terraform = [TF_K8S_BRIDGE if k8s else "# No Terraform changes required."]
    return PathRemediation(
        terraform="\n\n".join(terraform) + "\n",
        rego=_rego_module(rego, kubernetes),
        k8s="\n---\n".join(k8s or [K8S_NOT_APPLICABLE]) + "\n",
    )
