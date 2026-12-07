"""Deterministic structural graph diff between two analysis results."""

import pytest

from app.engine.diff import diff_analyses, diff_status
from app.engine.scenarios import analyze_scenario
from app.schemas import AnalysisResult, GraphEdge, GraphNode

TF_ID = "public-s3-overprivileged-lambda"
K8S_ID = "exposed-k8s-pod-cluster-admin"


def _base() -> AnalysisResult:
    return analyze_scenario(TF_ID)


def _extra_node(node_id: str) -> GraphNode:
    return GraphNode(
        id=node_id,
        label=node_id,
        resource_type="aws_s3_bucket",
        provider="aws",
        category="storage",
        exposure="internal",
        severity="low",
        risk_score=5,
    )


def test_identical_analyses_are_unchanged() -> None:
    base = _base()
    diff = diff_analyses(base, base)
    assert diff.status == "unchanged"
    assert not (diff.added_nodes or diff.removed_nodes or diff.changed_nodes)
    assert not (diff.added_edges or diff.removed_edges)
    assert not (diff.new_attack_paths or diff.resolved_attack_paths)
    assert len(diff.persisting_attack_paths) == len(base.attack_paths)
    assert diff.blast_radius_delta == 0
    assert diff.finops_delta_usd == 0.0
    assert diff.potential_savings_delta_usd == 0.0


def test_attack_paths_match_by_node_sequence_not_positional_id() -> None:
    base = _base()
    assert len(base.attack_paths) >= 2
    relabelled = [
        path.model_copy(update={"id": f"AP-{99 - index:02d}"})
        for index, path in enumerate(reversed(base.attack_paths))
    ]
    head = base.model_copy(update={"attack_paths": relabelled})
    diff = diff_analyses(base, head)
    assert not diff.new_attack_paths
    assert not diff.resolved_attack_paths
    persisting = [tuple(path.nodes) for path in diff.persisting_attack_paths]
    assert persisting == sorted(persisting)


def test_resolved_attack_path_lowers_blast_radius_and_improves() -> None:
    base = _base()
    resolved = base.attack_paths[0]
    head = base.model_copy(
        update={
            "attack_paths": base.attack_paths[1:],
            "blast_radius_score": base.blast_radius_score - 10,
        }
    )
    diff = diff_analyses(base, head)
    assert [path.nodes for path in diff.resolved_attack_paths] == [resolved.nodes]
    assert diff.blast_radius_delta == -10
    assert diff.base_blast_score == base.blast_radius_score
    assert diff.status == "improved"


def test_new_attack_path_regresses_even_when_blast_score_drops() -> None:
    base = _base()
    head = base.model_copy(update={"blast_radius_score": base.blast_radius_score - 5})
    smaller = base.model_copy(update={"attack_paths": base.attack_paths[1:]})
    diff = diff_analyses(smaller, head)
    assert [path.nodes for path in diff.new_attack_paths] == [
        base.attack_paths[0].nodes
    ]
    assert diff.status == "regressed"


def test_added_and_removed_nodes_and_edges_sorted() -> None:
    base = _base()
    removed_node = base.nodes[0]
    removed_edge = base.edges[0]
    new_nodes = [_extra_node("zz.bucket"), _extra_node("aa.bucket")]
    new_edges = [
        GraphEdge(
            source="zz.bucket",
            target="aa.bucket",
            relation="depends_on",
            is_attack_vector=False,
            label="z",
        ),
        GraphEdge(
            source="aa.bucket",
            target="zz.bucket",
            relation="reads",
            is_attack_vector=False,
            label="a",
        ),
    ]
    head = base.model_copy(
        update={
            "nodes": [*base.nodes[1:], *new_nodes],
            "edges": [*base.edges[1:], *new_edges],
        }
    )
    diff = diff_analyses(base, head)
    assert [node.id for node in diff.added_nodes] == ["aa.bucket", "zz.bucket"]
    assert [node.id for node in diff.removed_nodes] == [removed_node.id]
    assert [(e.source, e.target) for e in diff.added_edges] == [
        ("aa.bucket", "zz.bucket"),
        ("zz.bucket", "aa.bucket"),
    ]
    assert diff.removed_edges == [removed_edge]


def test_changed_nodes_report_risk_exposure_and_cost_fields() -> None:
    base = _base()
    target = base.nodes[0]
    mutated = target.model_copy(
        update={
            "risk_score": max(0, target.risk_score - 1),
            "exposure": "restricted" if target.exposure != "restricted" else "public",
            "monthly_cost_usd": target.monthly_cost_usd + 10.0,
        }
    )
    head = base.model_copy(update={"nodes": [mutated, *base.nodes[1:]]})
    diff = diff_analyses(base, head)
    assert len(diff.changed_nodes) == 1
    change = diff.changed_nodes[0]
    assert change.id == target.id
    expected_fields = ["exposure", "monthly_cost_usd"]
    if target.risk_score > 0:
        expected_fields.insert(0, "risk_score")
    assert change.changed_fields == expected_fields
    assert change.base_exposure == target.exposure
    assert change.head_monthly_cost_usd == target.monthly_cost_usd + 10.0


def test_finops_and_savings_deltas_are_rounded() -> None:
    base = _base()
    finops = base.finops.model_copy(
        update={
            "total_monthly_cost_usd": base.finops.total_monthly_cost_usd + 100.004,
            "potential_savings_usd": base.finops.potential_savings_usd + 12.345,
        }
    )
    head = base.model_copy(update={"finops": finops})
    diff = diff_analyses(base, head)
    assert diff.finops_delta_usd == 100.0
    assert diff.potential_savings_delta_usd == pytest.approx(12.35, abs=0.01)
    assert diff.base_monthly_cost_usd == base.finops.total_monthly_cost_usd
    assert diff.head_monthly_cost_usd == finops.total_monthly_cost_usd
    assert diff.status == "regressed"
    assert diff_analyses(head, base).status == "improved"


def test_cross_scenario_diff_is_deterministic() -> None:
    base, head = _base(), analyze_scenario(K8S_ID)
    first = diff_analyses(base, head)
    assert first == diff_analyses(base, head)
    assert len(first.added_nodes) == len(head.nodes)
    assert len(first.removed_nodes) == len(base.nodes)
    assert first.blast_radius_delta == (
        head.blast_radius_score - base.blast_radius_score
    )


@pytest.mark.parametrize(
    ("blast", "new", "resolved", "cost", "expected"),
    [
        (1, 0, 0, -50.0, "regressed"),
        (0, 1, 3, -50.0, "regressed"),
        (-1, 0, 0, 50.0, "improved"),
        (0, 0, 1, 50.0, "improved"),
        (0, 0, 0, 0.01, "regressed"),
        (0, 0, 0, -0.01, "improved"),
        (0, 0, 0, 0.0, "unchanged"),
    ],
)
def test_diff_status_precedence(
    blast: int, new: int, resolved: int, cost: float, expected: str
) -> None:
    assert diff_status(blast, new, resolved, cost) == expected
