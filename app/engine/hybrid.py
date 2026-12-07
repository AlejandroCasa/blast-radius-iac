"""Cross-layer hybrid linker: Kubernetes workload identity -> cloud IAM.

Joins a Terraform graph (plan JSON or HCL2) with a Kubernetes graph by adding
directed ``ServiceAccount -> identity`` ``assumes`` edges for:

1. AWS IRSA annotations (``eks.amazonaws.com/role-arn``) matching an
   ``aws_iam_role`` by exact ARN or role name.
2. ``aws_iam_role`` trust policies whose ``sts:AssumeRoleWithWebIdentity``
   conditions trust ``system:serviceaccount:<ns>:<sa>`` (wildcards allowed).
3. GKE / Azure Workload Identity annotations matching a
   ``google_service_account`` / ``azurerm_user_assigned_identity``.

Linked nodes are tagged ``identity_pivot`` so the attack-path BFS naturally
surfaces full ``Ingress -> ... -> ServiceAccount -> IAM -> data`` chains.
"""

import json
from collections.abc import Callable
from fnmatch import fnmatchcase

from app.engine.hcl_parser import parse_terraform_hcl
from app.engine.k8s_parser import parse_kubernetes_yaml
from app.engine.terraform_parser import (
    GCP_SA_DOMAIN,
    SERVICE_ACCOUNT_SUBJECT_PREFIX,
    parse_terraform_json,
)
from app.schemas import AnalysisResult, GraphEdge, GraphNode, TerraformFormat

IRSA_LABEL = "IRSA assumes IAM role"
GCP_LABEL = "Workload Identity impersonates GCP service account"
AZURE_LABEL = "Workload Identity federates Azure managed identity"
ENVELOPE_KEYS: tuple[str, str] = ("terraform", "kubernetes")
TERRAFORM_FORMATS: frozenset[str] = frozenset(
    {"auto", "terraform_json", "terraform_hcl"}
)

Graph = tuple[list[GraphNode], list[GraphEdge]]
Matcher = Callable[[GraphNode, GraphNode], bool]

TERRAFORM_PARSERS: dict[str, Callable[[str], Graph]] = {
    "terraform_json": parse_terraform_json,
    "terraform_hcl": parse_terraform_hcl,
}


class HybridPayloadError(ValueError):
    """Raised when a hybrid Terraform + Kubernetes payload is unusable."""


# --------------------------------------------------------------------------- #
# Identity matchers
# --------------------------------------------------------------------------- #


def _meta(node: GraphNode, key: str) -> str:
    value = node.metadata.get(key)
    return value if isinstance(value, str) else ""


def service_account_subject(account: GraphNode) -> str:
    """The OIDC ``sub`` claim Kubernetes issues for a ServiceAccount token."""
    namespace, name = _meta(account, "namespace"), _meta(account, "name")
    return f"{SERVICE_ACCOUNT_SUBJECT_PREFIX}{namespace}:{name}"


def matches_irsa_annotation(account: GraphNode, role: GraphNode) -> bool:
    """IRSA annotation names the role by exact ARN or by role name."""
    arn = _meta(account, "irsa_role_arn")
    if arn and arn == _meta(role, "arn"):
        return True
    name = _meta(account, "irsa_role_name")
    return bool(name) and name == _meta(role, "resource_name")


def matches_irsa_trust(account: GraphNode, role: GraphNode) -> bool:
    """The role trust policy admits this ServiceAccount's OIDC subject."""
    subject = service_account_subject(account)
    patterns = [p for p in _meta(role, "irsa_subjects").split(",") if p]
    return any(fnmatchcase(subject, pattern) for pattern in patterns)


def matches_gcp(account: GraphNode, target: GraphNode) -> bool:
    """GKE annotation email matches the GCP service account email/account id."""
    email = _meta(account, "gcp_service_account")
    if not email:
        return False
    if email == _meta(target, "gcp_email"):
        return True
    local, _, domain = email.partition("@")
    project = domain.removesuffix(GCP_SA_DOMAIN)
    same_account = bool(local) and local == _meta(target, "gcp_account_id")
    return same_account and _meta(target, "gcp_project") in {"", project}


def matches_azure(account: GraphNode, target: GraphNode) -> bool:
    """Azure annotation client id matches the identity client id (or name)."""
    client_id = _meta(account, "azure_client_id")
    candidates = {_meta(target, "azure_client_id"), _meta(target, "resource_name")}
    return bool(client_id) and client_id in candidates


LINK_RULES: tuple[tuple[str, Matcher, str], ...] = (
    ("aws_iam_role", matches_irsa_annotation, IRSA_LABEL),
    ("aws_iam_role", matches_irsa_trust, IRSA_LABEL),
    ("google_service_account", matches_gcp, GCP_LABEL),
    ("azurerm_user_assigned_identity", matches_azure, AZURE_LABEL),
)


# --------------------------------------------------------------------------- #
# Linking
# --------------------------------------------------------------------------- #


def _service_accounts(nodes: list[GraphNode]) -> list[GraphNode]:
    accounts = [
        node
        for node in nodes
        if node.provider == "kubernetes" and node.resource_type == "ServiceAccount"
    ]
    return sorted(accounts, key=lambda node: node.id)


def _rule_links(
    accounts: list[GraphNode], tf_nodes: list[GraphNode], rule: tuple[str, Matcher, str]
) -> list[GraphEdge]:
    resource_type, matches, label = rule
    targets = [node for node in tf_nodes if node.resource_type == resource_type]
    return [
        GraphEdge(
            source=account.id,
            target=target.id,
            relation="assumes",
            is_attack_vector=True,
            label=label,
        )
        for account in accounts
        for target in targets
        if matches(account, target)
    ]


def identity_links(
    tf_nodes: list[GraphNode], k8s_nodes: list[GraphNode]
) -> list[GraphEdge]:
    """All ``ServiceAccount -> cloud identity`` edges, de-duplicated and sorted."""
    accounts = _service_accounts(k8s_nodes)
    links: dict[tuple[str, str], GraphEdge] = {}
    for rule in LINK_RULES:
        for edge in _rule_links(accounts, tf_nodes, rule):
            links.setdefault((edge.source, edge.target), edge)
    return [links[key] for key in sorted(links)]


def _mark_pivot(node: GraphNode) -> GraphNode:
    metadata = {**node.metadata, "identity_pivot": True}
    return node.model_copy(update={"metadata": metadata})


def link_hybrid_layers(
    tf_nodes: list[GraphNode],
    tf_edges: list[GraphEdge],
    k8s_nodes: list[GraphNode],
    k8s_edges: list[GraphEdge],
) -> Graph:
    """Merge both layers and add cross-layer workload identity edges."""
    links = identity_links(tf_nodes, k8s_nodes)
    pivots = {edge.source for edge in links} | {edge.target for edge in links}
    by_id: dict[str, GraphNode] = {}
    for node in [*tf_nodes, *k8s_nodes]:
        by_id.setdefault(node.id, _mark_pivot(node) if node.id in pivots else node)
    edges: dict[tuple[str, str], GraphEdge] = {}
    for edge in [*tf_edges, *k8s_edges, *links]:
        edges.setdefault((edge.source, edge.target), edge)
    nodes = [by_id[key] for key in sorted(by_id)]
    return nodes, [edges[key] for key in sorted(edges)]


# --------------------------------------------------------------------------- #
# Parsing & analysis entrypoints
# --------------------------------------------------------------------------- #


def resolve_terraform_format(payload: str, terraform_format: str) -> str:
    """Pick JSON plan vs HCL2 for the Terraform layer."""
    if terraform_format not in TERRAFORM_FORMATS:
        raise HybridPayloadError(f"unsupported terraform_format '{terraform_format}'")
    if terraform_format != "auto":
        return terraform_format
    return "terraform_json" if payload.lstrip().startswith("{") else "terraform_hcl"


def parse_hybrid(
    terraform_payload: str,
    kubernetes_payload: str,
    terraform_format: str = "auto",
) -> Graph:
    """Parse and link a Terraform layer with a Kubernetes YAML layer."""
    if not terraform_payload.strip() or not kubernetes_payload.strip():
        raise HybridPayloadError("hybrid analysis needs terraform and kubernetes")
    resolved = resolve_terraform_format(terraform_payload, terraform_format)
    tf_nodes, tf_edges = TERRAFORM_PARSERS[resolved](terraform_payload)
    k8s_nodes, k8s_edges = parse_kubernetes_yaml(kubernetes_payload)
    return link_hybrid_layers(tf_nodes, tf_edges, k8s_nodes, k8s_edges)


def is_hybrid_envelope(document: object) -> bool:
    """Whether a decoded JSON document is a ``{terraform, kubernetes}`` envelope."""
    return isinstance(document, dict) and all(k in document for k in ENVELOPE_KEYS)


def _envelope_layer(envelope: dict[str, object], key: str) -> str:
    layer = envelope.get(key)
    if key == "terraform" and isinstance(layer, dict):
        return json.dumps(layer)
    if not isinstance(layer, str):
        raise HybridPayloadError(f"hybrid envelope '{key}' must be a string")
    return layer


def parse_hybrid_payload(payload: str) -> Graph:
    """Parse a JSON envelope ``{"terraform": ..., "kubernetes": ...}``."""
    try:
        envelope = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise HybridPayloadError(f"invalid JSON payload: {exc.msg}") from exc
    if not is_hybrid_envelope(envelope):
        raise HybridPayloadError(
            "hybrid payload must be a JSON object with 'terraform' and 'kubernetes'"
        )
    return parse_hybrid(
        _envelope_layer(envelope, "terraform"),
        _envelope_layer(envelope, "kubernetes"),
        str(envelope.get("terraform_format", "auto")),
    )


def analyze_hybrid(
    terraform_payload: str,
    kubernetes_payload: str,
    scenario_name: str = "hybrid-stack",
    terraform_format: TerraformFormat = "auto",
) -> AnalysisResult:
    """Full cross-layer analysis of Terraform (JSON or HCL2) + Kubernetes YAML."""
    # Imported lazily: the analyzer dispatches hybrid envelopes back into this
    # module, so a top-level import would be circular.
    from app.engine.analyzer import analyze_graph

    nodes, edges = parse_hybrid(terraform_payload, kubernetes_payload, terraform_format)
    return analyze_graph(scenario_name, "hybrid", nodes, edges)
