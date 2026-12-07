"""Deterministic structural diff between two analysis results (head vs base).

Nodes are matched by ``id``, edges by ``(source, target, relation)``, and attack
paths by their canonical node sequence (``tuple(path.nodes)``) so positional
``AP-01`` identifiers never cause false positives across snapshots.
"""

from collections.abc import Iterable

from app.schemas import (
    AnalysisResult,
    AttackPath,
    DiffStatus,
    GraphDiffResult,
    GraphEdge,
    GraphNode,
    NodeChange,
)

EdgeKey = tuple[str, str, str]
PathKey = tuple[str, ...]


def edge_key(edge: GraphEdge) -> EdgeKey:
    """Identity of an edge: endpoints plus relation."""
    return edge.source, edge.target, edge.relation


def path_key(path: AttackPath) -> PathKey:
    """Canonical identity of an attack path: its ordered node sequence."""
    return tuple(path.nodes)


def _index_paths(paths: Iterable[AttackPath]) -> dict[PathKey, AttackPath]:
    index: dict[PathKey, AttackPath] = {}
    for path in paths:
        index.setdefault(path_key(path), path)
    return index


def _index_edges(edges: Iterable[GraphEdge]) -> dict[EdgeKey, GraphEdge]:
    return {edge_key(edge): edge for edge in edges}


def _node_change(base: GraphNode, head: GraphNode) -> NodeChange | None:
    changed = [
        name
        for name, before, after in (
            ("risk_score", base.risk_score, head.risk_score),
            ("exposure", base.exposure, head.exposure),
            ("monthly_cost_usd", base.monthly_cost_usd, head.monthly_cost_usd),
        )
        if before != after
    ]
    if not changed:
        return None
    return NodeChange(
        id=head.id,
        label=head.label,
        changed_fields=changed,
        base_risk_score=base.risk_score,
        head_risk_score=head.risk_score,
        base_exposure=base.exposure,
        head_exposure=head.exposure,
        base_monthly_cost_usd=base.monthly_cost_usd,
        head_monthly_cost_usd=head.monthly_cost_usd,
    )


def diff_nodes(
    base: list[GraphNode], head: list[GraphNode]
) -> tuple[list[GraphNode], list[GraphNode], list[NodeChange]]:
    """Added, removed, and changed nodes, each sorted by ``id``."""
    base_by_id = {node.id: node for node in base}
    head_by_id = {node.id: node for node in head}
    added = [head_by_id[i] for i in sorted(head_by_id.keys() - base_by_id.keys())]
    removed = [base_by_id[i] for i in sorted(base_by_id.keys() - head_by_id.keys())]
    shared = sorted(base_by_id.keys() & head_by_id.keys())
    changes = (_node_change(base_by_id[i], head_by_id[i]) for i in shared)
    return added, removed, [change for change in changes if change is not None]


def diff_edges(
    base: list[GraphEdge], head: list[GraphEdge]
) -> tuple[list[GraphEdge], list[GraphEdge]]:
    """Added and removed edges, sorted by ``(source, target, relation)``."""
    base_index = _index_edges(base)
    head_index = _index_edges(head)
    added = [head_index[k] for k in sorted(head_index.keys() - base_index.keys())]
    removed = [base_index[k] for k in sorted(base_index.keys() - head_index.keys())]
    return added, removed


def diff_attack_paths(
    base: list[AttackPath], head: list[AttackPath]
) -> tuple[list[AttackPath], list[AttackPath], list[AttackPath]]:
    """New, resolved, and persisting paths, each sorted by node sequence."""
    base_index = _index_paths(base)
    head_index = _index_paths(head)
    new = [head_index[k] for k in sorted(head_index.keys() - base_index.keys())]
    resolved = [base_index[k] for k in sorted(base_index.keys() - head_index.keys())]
    persisting = [head_index[k] for k in sorted(head_index.keys() & base_index.keys())]
    return new, resolved, persisting


def diff_status(
    blast_delta: int, new_paths: int, resolved_paths: int, finops_delta: float
) -> DiffStatus:
    """Security signals dominate; FinOps only breaks a security tie.

    Any new attack path or blast-radius increase is a regression even if other
    signals improved (conservative, fail-closed for review gates).
    """
    if blast_delta > 0 or new_paths:
        return "regressed"
    if blast_delta < 0 or resolved_paths:
        return "improved"
    if finops_delta > 0:
        return "regressed"
    if finops_delta < 0:
        return "improved"
    return "unchanged"


def diff_analyses(base: AnalysisResult, head: AnalysisResult) -> GraphDiffResult:
    """Compare ``head`` against ``base`` deterministically."""
    added_nodes, removed_nodes, changed_nodes = diff_nodes(base.nodes, head.nodes)
    added_edges, removed_edges = diff_edges(base.edges, head.edges)
    new, resolved, persisting = diff_attack_paths(base.attack_paths, head.attack_paths)
    blast_delta = head.blast_radius_score - base.blast_radius_score
    base_cost = base.finops.total_monthly_cost_usd
    head_cost = head.finops.total_monthly_cost_usd
    finops_delta = round(head_cost - base_cost, 2)
    base_savings = base.finops.potential_savings_usd
    head_savings = head.finops.potential_savings_usd
    return GraphDiffResult(
        added_nodes=added_nodes,
        removed_nodes=removed_nodes,
        changed_nodes=changed_nodes,
        added_edges=added_edges,
        removed_edges=removed_edges,
        new_attack_paths=new,
        resolved_attack_paths=resolved,
        persisting_attack_paths=persisting,
        base_blast_score=base.blast_radius_score,
        head_blast_score=head.blast_radius_score,
        blast_radius_delta=blast_delta,
        base_monthly_cost_usd=base_cost,
        head_monthly_cost_usd=head_cost,
        finops_delta_usd=finops_delta,
        base_potential_savings_usd=base_savings,
        head_potential_savings_usd=head_savings,
        potential_savings_delta_usd=round(head_savings - base_savings, 2),
        status=diff_status(blast_delta, len(new), len(resolved), finops_delta),
    )
