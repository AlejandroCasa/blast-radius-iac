"""Mutable graph builder shared by the Terraform and Kubernetes parsers."""

from dataclasses import dataclass, field

from app.schemas import (
    Category,
    Exposure,
    GraphEdge,
    GraphNode,
    MetadataValue,
    Provider,
    Relation,
    Severity,
)

CATEGORY_BASE_RISK: dict[str, int] = {
    "secret": 40,  # nosec B105 - resource category key
    "database": 40,
    "iam": 35,
    "k8s_rbac": 30,
    "storage": 30,
    "compute": 20,
    "k8s_workload": 20,
    "ingress": 20,
    "network": 10,
}

EXPOSURE_RISK: dict[str, int] = {"public": 25, "internal": 5, "restricted": 0}

FLAG_WEIGHTS: dict[str, int] = {
    "cluster_admin": 35,
    "iam_privilege_escalation": 30,
    "public_database": 30,
    "public_bucket": 25,
    "open_database_port": 35,
    "privileged_container": 25,
    "wildcard_iam_action": 20,
    "rbac_wildcard": 20,
    "public_function_url": 20,
    "rbac_secrets_access": 15,
    "open_security_group": 15,
    "missing_network_policy": 15,
    "wildcard_iam_resource": 10,
    "runs_as_root": 10,
    "automount_sa_token": 10,  # nosec B105 - risk flag name
    "unencrypted_storage": 10,
    "public_load_balancer": 10,
    "public_service": 10,
    "public_ingress": 10,
    "public_instance": 10,
}

SENSITIVE_CATEGORIES: frozenset[str] = frozenset(
    {"iam", "database", "storage", "secret"}
)

NON_ATTACK_RELATIONS: frozenset[str] = frozenset({"depends_on"})


@dataclass
class NodeDraft:
    """A node under construction; finalized into an immutable ``GraphNode``."""

    id: str
    label: str
    resource_type: str
    provider: Provider
    category: Category
    exposure: Exposure
    flags: list[str] = field(default_factory=list)
    metadata: dict[str, MetadataValue] = field(default_factory=dict)

    def flag(self, code: str) -> None:
        """Attach a risk flag once, preserving insertion order."""
        if code not in self.flags:
            self.flags.append(code)


def severity_for(score: int) -> Severity:
    """Map a 0-100 risk score to a severity band."""
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def risk_score_for(draft: NodeDraft) -> int:
    """Compute a deterministic, capped 0-100 risk score for a node draft."""
    score = CATEGORY_BASE_RISK[draft.category] + EXPOSURE_RISK[draft.exposure]
    score += sum(FLAG_WEIGHTS.get(code, 5) for code in draft.flags)
    return min(100, score)


def finalize_node(draft: NodeDraft) -> GraphNode:
    """Freeze a draft into a scored ``GraphNode``."""
    score = risk_score_for(draft)
    metadata = dict(draft.metadata)
    metadata["risk_flags"] = ",".join(draft.flags)
    return GraphNode(
        id=draft.id,
        label=draft.label,
        resource_type=draft.resource_type,
        provider=draft.provider,
        category=draft.category,
        exposure=draft.exposure,
        severity=severity_for(score),
        risk_score=score,
        metadata=metadata,
    )


def node_flags(node: GraphNode) -> list[str]:
    """Return the risk flag codes recorded on a finalized node."""
    raw = str(node.metadata.get("risk_flags", ""))
    return [code for code in raw.split(",") if code]


def is_sensitive(node: GraphNode) -> bool:
    """Whether a node is a crown-jewel target (data, identity, or cluster-admin)."""
    if node.category in SENSITIVE_CATEGORIES:
        return True
    return node.category == "k8s_rbac" and "cluster_admin" in node_flags(node)


@dataclass
class GraphBuilder:
    """Accumulates node drafts and de-duplicated directed edges."""

    drafts: dict[str, NodeDraft] = field(default_factory=dict)
    edges: dict[tuple[str, str], GraphEdge] = field(default_factory=dict)

    def add(self, draft: NodeDraft) -> NodeDraft:
        """Register a draft, returning the existing one if the id is taken."""
        return self.drafts.setdefault(draft.id, draft)

    def connect(self, source: str, target: str, relation: Relation, label: str) -> None:
        """Add a directed edge once; self-loops and dangling ends are ignored."""
        if source == target or source not in self.drafts or target not in self.drafts:
            return
        key = (source, target)
        if key in self.edges:
            return
        self.edges[key] = GraphEdge(
            source=source,
            target=target,
            relation=relation,
            is_attack_vector=relation not in NON_ATTACK_RELATIONS,
            label=label,
        )

    def build(self) -> tuple[list[GraphNode], list[GraphEdge]]:
        """Finalize nodes and edges in deterministic (sorted) order."""
        nodes = [finalize_node(self.drafts[key]) for key in sorted(self.drafts)]
        edges = [self.edges[key] for key in sorted(self.edges)]
        return nodes, edges
