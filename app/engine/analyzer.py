"""Graph analysis: BFS blast radius, attack-path discovery, and full pipeline."""

import json
import re
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from app.engine.catalog import load_heuristics
from app.engine.finops import apply_costs, summarize_finops
from app.engine.graph import is_sensitive, node_flags
from app.engine.hcl_parser import parse_terraform_hcl
from app.engine.hybrid import is_hybrid_envelope, parse_hybrid_payload
from app.engine.k8s_parser import parse_kubernetes_yaml
from app.engine.remediation import remediation_for_path
from app.engine.terraform_parser import parse_terraform_json
from app.schemas import (
    AnalysisResult,
    AttackPath,
    BlastRadiusImpact,
    GraphEdge,
    GraphNode,
    PathSeverity,
    RequestFormat,
    SourceFormat,
)

_SCORING = load_heuristics().scoring

DEPTH_DECAY: float = _SCORING.depth_decay
CRITICAL_ASSET_BONUS: int = _SCORING.critical_asset_bonus
PUBLIC_ORIGIN_BONUS: int = _SCORING.public_origin_bonus
MAX_ATTACK_PATHS: int = _SCORING.max_attack_paths
PATH_SCORE_BONUS: dict[str, int] = {
    severity: bonus for severity, bonus in _SCORING.path_score_bonus.items()
}
SEVERITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}
TERRAFORM_KEYS: tuple[str, ...] = (
    "planned_values",
    "resource_changes",
    "configuration",
    "format_version",
)
HCL_RESOURCE_BLOCK = re.compile(
    r'^[ \t]*resource[ \t]+"[^"\n]+"[ \t]+"[^"\n]+"[ \t]*\{', re.MULTILINE
)
PARSERS: dict[str, Callable[[str], tuple[list[GraphNode], list[GraphEdge]]]] = {
    "terraform_json": parse_terraform_json,
    "terraform_hcl": parse_terraform_hcl,
    "kubernetes_yaml": parse_kubernetes_yaml,
    "hybrid": parse_hybrid_payload,
}


class AnalysisError(ValueError):
    """Raised when a payload cannot be analyzed."""


@dataclass(frozen=True)
class Graph:
    """Indexed, read-only view of nodes and adjacency lists."""

    nodes: dict[str, GraphNode]
    edges: list[GraphEdge]
    adjacency: dict[str, list[str]]
    attack_adjacency: dict[str, list[str]]


def build_graph(nodes: Iterable[GraphNode], edges: list[GraphEdge]) -> Graph:
    """Index nodes and build sorted adjacency lists (all edges / attack only)."""
    by_id = {node.id: node for node in nodes}
    adjacency: dict[str, list[str]] = {node_id: [] for node_id in by_id}
    attack: dict[str, list[str]] = {node_id: [] for node_id in by_id}
    for edge in edges:
        adjacency[edge.source].append(edge.target)
        if edge.is_attack_vector:
            attack[edge.source].append(edge.target)
    for targets in (*adjacency.values(), *attack.values()):
        targets.sort()
    return Graph(by_id, edges, adjacency, attack)


def bfs(adjacency: dict[str, list[str]], origin: str) -> dict[str, str | None]:
    """Breadth-first parents map (origin maps to ``None``), sorted neighbours."""
    parents: dict[str, str | None] = {origin: None}
    queue: deque[str] = deque([origin])
    while queue:
        current = queue.popleft()
        for neighbour in adjacency.get(current, []):
            if neighbour not in parents:
                parents[neighbour] = current
                queue.append(neighbour)
    return parents


def _depths(parents: dict[str, str | None], origin: str) -> dict[str, int]:
    depths = {origin: 0}
    for node_id in parents:
        chain = 0
        cursor = parents[node_id]
        while cursor is not None:
            chain += 1
            cursor = parents[cursor]
        depths[node_id] = chain
    return depths


def compute_impact(graph: Graph, origin: str) -> BlastRadiusImpact:
    """Deterministic weighted blast radius if ``origin`` is compromised."""
    depths = _depths(bfs(graph.adjacency, origin), origin)
    affected = sorted(node_id for node_id in depths if node_id != origin)
    critical = [n for n in affected if is_sensitive(graph.nodes[n])]
    raw = sum(
        graph.nodes[n].risk_score / 10 * DEPTH_DECAY ** (depths[n] - 1)
        for n in affected
    )
    raw += CRITICAL_ASSET_BONUS * len(critical)
    if affected and graph.nodes[origin].exposure == "public":
        raw += PUBLIC_ORIGIN_BONUS
    return BlastRadiusImpact(
        origin_node_id=origin,
        affected_node_ids=affected,
        blast_radius_score=min(100, round(raw)),
        max_depth=max(depths.values()),
        critical_assets_reached=critical,
    )


# --------------------------------------------------------------------------- #
# Attack paths
# --------------------------------------------------------------------------- #


def entrypoints(graph: Graph) -> list[str]:
    """Public nodes plus privileged workloads lacking network isolation."""
    exposed_workload = {"privileged_container", "missing_network_policy"}
    return sorted(
        node.id
        for node in graph.nodes.values()
        if node.exposure == "public" or exposed_workload <= set(node_flags(node))
    )


def _chain(parents: dict[str, str | None], target: str) -> tuple[str, ...]:
    chain: list[str] = []
    cursor: str | None = target
    while cursor is not None:
        chain.append(cursor)
        cursor = parents[cursor]
    return tuple(reversed(chain))


def candidate_paths(graph: Graph) -> list[tuple[str, ...]]:
    """Shortest attack-vector chains from every entrypoint to sensitive assets."""
    found: set[tuple[str, ...]] = set()
    for entry in entrypoints(graph):
        parents = bfs(graph.attack_adjacency, entry)
        for node_id in parents:
            if is_sensitive(graph.nodes[node_id]):
                found.add(_chain(parents, node_id))
    return sorted(found)


def _contains(outer: tuple[str, ...], inner: tuple[str, ...]) -> bool:
    if len(inner) >= len(outer):
        return False
    return any(
        outer[i : i + len(inner)] == inner for i in range(len(outer) - len(inner) + 1)
    )


def maximal_paths(paths: list[tuple[str, ...]]) -> list[tuple[str, ...]]:
    """Drop paths that are a contiguous sub-chain of a longer path."""
    return [path for path in paths if not any(_contains(o, path) for o in paths)]


def path_severity(nodes: list[GraphNode]) -> PathSeverity:
    """The worst node severity along the path, floored at ``medium``."""
    worst = min(SEVERITY_RANK[node.severity] for node in nodes)
    if worst == 0:
        return "critical"
    return "high" if worst == 1 else "medium"


def _summary(graph: Graph, path: tuple[str, ...]) -> str:
    edges = {(e.source, e.target): e for e in graph.edges}
    hops = [
        f"{graph.nodes[a].label} -[{edges[(a, b)].relation}]-> {graph.nodes[b].label}"
        for a, b in zip(path, path[1:], strict=False)
    ]
    entry, target = graph.nodes[path[0]], graph.nodes[path[-1]]
    if not hops:
        return f"{entry.label} is directly exposed ({entry.exposure})."
    flags = sorted({flag for n in path for flag in node_flags(graph.nodes[n])})
    return (
        f"An attacker reaching {entry.label} ({entry.exposure}) can pivot to "
        f"{target.label} ({target.category}) in {len(hops)} hop(s): "
        f"{'; '.join(hops)}. Risk flags: {', '.join(flags) or 'none'}."
    )


def build_attack_path(graph: Graph, path: tuple[str, ...], index: int) -> AttackPath:
    """Materialize an ``AttackPath`` with severity, summary, and remediation."""
    nodes = [graph.nodes[node_id] for node_id in path]
    fixes = remediation_for_path(nodes)
    return AttackPath(
        id=f"AP-{index:02d}",
        title=f"{nodes[0].label} -> {nodes[-1].label}",
        severity=path_severity(nodes),
        nodes=list(path),
        edges=[f"{a}->{b}" for a, b in zip(path, path[1:], strict=False)],
        summary=_summary(graph, path),
        remediation_terraform=fixes.terraform,
        remediation_opa_rego=fixes.rego,
        remediation_k8s=fixes.k8s,
    )


def detect_attack_paths(graph: Graph) -> list[AttackPath]:
    """Find, de-duplicate, rank, and materialize critical attack paths."""
    paths = maximal_paths(candidate_paths(graph))

    def rank(path: tuple[str, ...]) -> tuple[int, int, tuple[str, ...]]:
        severity = path_severity([graph.nodes[n] for n in path])
        return SEVERITY_RANK[severity], -len(path), path

    ranked = sorted(paths, key=rank)[:MAX_ATTACK_PATHS]
    return [build_attack_path(graph, p, i) for i, p in enumerate(ranked, start=1)]


def overall_score(
    impacts: dict[str, BlastRadiusImpact], paths: list[AttackPath]
) -> int:
    """Scenario score: worst single-node blast radius plus attack-path pressure."""
    worst = max((impact.blast_radius_score for impact in impacts.values()), default=0)
    pressure = sum(PATH_SCORE_BONUS[path.severity] for path in paths)
    return min(100, worst + pressure)


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #


def detect_format(payload: str) -> SourceFormat:
    """Auto-detect Terraform JSON, HCL2, hybrid envelope, or Kubernetes YAML."""
    stripped = payload.lstrip()
    if not stripped.startswith("{"):
        is_hcl = HCL_RESOURCE_BLOCK.search(stripped) is not None
        return "terraform_hcl" if is_hcl else "kubernetes_yaml"
    try:
        document = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise AnalysisError(f"invalid JSON payload: {exc.msg}") from exc
    return _detect_json_format(document)


def _detect_json_format(document: object) -> SourceFormat:
    if is_hybrid_envelope(document):
        return "hybrid"
    if isinstance(document, dict) and any(k in document for k in TERRAFORM_KEYS):
        return "terraform_json"
    return "kubernetes_yaml"


def resolve_format(payload: str, request_format: RequestFormat) -> SourceFormat:
    """Honour an explicit format or fall back to auto-detection."""
    if request_format == "auto":
        return detect_format(payload)
    return request_format


def _parse(
    payload: str, source_format: SourceFormat
) -> tuple[list[GraphNode], list[GraphEdge]]:
    return PARSERS[source_format](payload)


def analyze_graph(
    scenario_name: str,
    source_format: SourceFormat,
    nodes: list[GraphNode],
    edges: list[GraphEdge],
) -> AnalysisResult:
    """Run costing, blast-radius BFS, and attack-path detection on a graph."""
    costed = apply_costs(nodes)
    graph = build_graph(costed, edges)
    impacts = {node_id: compute_impact(graph, node_id) for node_id in graph.nodes}
    paths = detect_attack_paths(graph)
    return AnalysisResult(
        scenario_name=scenario_name,
        source_format=source_format,
        nodes=costed,
        edges=edges,
        attack_paths=paths,
        blast_radius_score=overall_score(impacts, paths),
        blast_impacts=impacts,
        finops=summarize_finops(costed),
        findings_count=sum(len(node_flags(node)) for node in costed),
    )


def analyze_payload(
    payload: str, request_format: RequestFormat = "auto", scenario_name: str = "custom"
) -> AnalysisResult:
    """Parse and analyze Terraform (JSON/HCL2), Kubernetes, or hybrid input."""
    if not payload.strip():
        raise AnalysisError("payload is empty")
    source_format = resolve_format(payload, request_format)
    nodes, edges = _parse(payload, source_format)
    return analyze_graph(scenario_name, source_format, nodes, edges)
