"""Tests for BFS blast radius, attack-path discovery, remediation, and pipeline."""

import pytest

from app.engine.analyzer import (
    AnalysisError,
    analyze_payload,
    build_graph,
    compute_impact,
    detect_attack_paths,
    detect_format,
    entrypoints,
    maximal_paths,
    overall_score,
    path_severity,
    resolve_format,
)
from app.engine.graph import GraphBuilder, NodeDraft, finalize_node, severity_for
from app.engine.remediation import remediation_for_path
from app.schemas import Category, Exposure, GraphNode, Provider


def _draft(
    node_id: str,
    category: Category,
    exposure: Exposure = "internal",
    flags: tuple[str, ...] = (),
    provider: Provider = "aws",
) -> NodeDraft:
    draft = NodeDraft(
        id=node_id,
        label=node_id,
        resource_type=f"test_{category}",
        provider=provider,
        category=category,
        exposure=exposure,
        metadata={"name": node_id, "namespace": "prod"},
    )
    for flag in flags:
        draft.flag(flag)
    return draft


def _chain_builder() -> GraphBuilder:
    builder = GraphBuilder()
    builder.add(_draft("lb", "ingress", "public", ("public_load_balancer",)))
    builder.add(_draft("app", "compute"))
    builder.add(_draft("role", "iam", "restricted", ("wildcard_iam_action",)))
    builder.add(_draft("db", "database"))
    builder.add(_draft("vpc", "network"))
    builder.connect("lb", "app", "routes_to", "routes")
    builder.connect("app", "role", "assumes", "assumes")
    builder.connect("role", "db", "writes", "rds:*")
    builder.connect("app", "vpc", "depends_on", "in vpc")
    builder.connect("app", "app", "depends_on", "self loop ignored")
    builder.connect("app", "ghost", "depends_on", "dangling ignored")
    builder.connect("lb", "app", "allows", "duplicate ignored")
    return builder


def test_graph_builder_dedupes_and_ignores_invalid_edges() -> None:
    nodes, edges = _chain_builder().build()
    assert [n.id for n in nodes] == sorted(n.id for n in nodes)
    assert len(edges) == 4
    assert {e.relation for e in edges if e.source == "lb"} == {"routes_to"}


def test_compute_impact_reaches_downstream_with_depths() -> None:
    graph = build_graph(*_chain_builder().build())
    impact = compute_impact(graph, "lb")
    assert impact.affected_node_ids == ["app", "db", "role", "vpc"]
    assert impact.max_depth == 3
    assert impact.critical_assets_reached == ["db", "role"]
    assert 0 < impact.blast_radius_score <= 100
    leaf = compute_impact(graph, "db")
    assert leaf.affected_node_ids == []
    assert leaf.blast_radius_score == 0
    assert leaf.max_depth == 0


def test_attack_paths_from_public_entry_are_maximal_and_ranked() -> None:
    graph = build_graph(*_chain_builder().build())
    paths = detect_attack_paths(graph)
    assert [p.nodes for p in paths] == [["lb", "app", "role", "db"]]
    path = paths[0]
    assert path.id == "AP-01"
    assert path.edges == ["lb->app", "app->role", "role->db"]
    assert "3 hop(s)" in path.summary
    assert "aws_wafv2_web_acl_association" in path.remediation_terraform
    assert path.remediation_opa_rego.startswith("package blastradius.terraform")
    assert path.remediation_k8s.startswith("# No Kubernetes objects")
    assert overall_score({}, []) == 0


def test_privileged_isolated_workload_is_an_entrypoint() -> None:
    builder = GraphBuilder()
    flags = ("privileged_container", "missing_network_policy")
    builder.add(_draft("pod", "k8s_workload", flags=flags, provider="kubernetes"))
    builder.add(_draft("secret", "secret", "restricted", provider="kubernetes"))
    builder.connect("pod", "secret", "reads", "mounts")
    graph = build_graph(*builder.build())
    assert entrypoints(graph) == ["pod"]
    path = detect_attack_paths(graph)[0]
    assert path.severity == "high"
    assert path.remediation_opa_rego.startswith("package blastradius.kubernetes")
    assert "kind: NetworkPolicy" in path.remediation_k8s
    assert "kubernetes_manifest" in path.remediation_terraform


def test_directly_exposed_sensitive_asset_yields_single_node_path() -> None:
    builder = GraphBuilder()
    builder.add(_draft("bucket", "storage", "public", ("public_bucket",)))
    paths = detect_attack_paths(build_graph(*builder.build()))
    assert paths[0].nodes == ["bucket"]
    assert "directly exposed" in paths[0].summary


def test_maximal_paths_drop_contained_chains() -> None:
    paths = [("a",), ("a", "b"), ("a", "b", "c"), ("x", "b", "c"), ("b", "c")]
    assert maximal_paths(paths) == [("a", "b", "c"), ("x", "b", "c")]


@pytest.mark.parametrize(
    ("scores", "expected"),
    [
        ((90, 10), "critical"),
        ((65, 10), "high"),
        ((40, 10), "medium"),
        ((5,), "medium"),
    ],
)
def test_path_severity_bands(scores: tuple[int, ...], expected: str) -> None:
    nodes: list[GraphNode] = []
    for index, score in enumerate(scores):
        node = finalize_node(_draft(f"n{index}", "network"))
        update = {"risk_score": score, "severity": severity_for(score)}
        nodes.append(node.model_copy(update=update))
    assert path_severity(nodes) == expected


def test_remediation_fallbacks_for_unflagged_nodes() -> None:
    node: GraphNode = finalize_node(_draft("vpc", "network", flags=("custom_flag",)))
    fixes = remediation_for_path([node])
    assert fixes.terraform.startswith("# No Terraform changes required.")
    assert "warn contains msg" in fixes.rego
    assert fixes.k8s.startswith("# No Kubernetes objects")


def test_detect_and_resolve_format() -> None:
    assert detect_format('{"format_version": "1.2"}') == "terraform_json"
    assert detect_format("apiVersion: v1\nkind: Secret") == "kubernetes_yaml"
    assert detect_format('{"kind": "Secret"}') == "kubernetes_yaml"
    with pytest.raises(AnalysisError, match="invalid JSON"):
        detect_format("{oops")
    assert resolve_format("{}", "terraform_json") == "terraform_json"
    assert resolve_format("{}", "kubernetes_yaml") == "kubernetes_yaml"


def test_analyze_payload_supports_json_encoded_kubernetes() -> None:
    payload = (
        '{"apiVersion": "v1", "kind": "Secret", '
        '"metadata": {"name": "s", "namespace": "a"}}'
    )
    result = analyze_payload(payload, scenario_name="json-k8s")
    assert result.source_format == "kubernetes_yaml"
    assert result.scenario_name == "json-k8s"
    assert result.attack_paths == []
    assert result.findings_count == 0


def test_analyze_payload_rejects_blank_input() -> None:
    with pytest.raises(AnalysisError, match="empty"):
        analyze_payload("   \n")
