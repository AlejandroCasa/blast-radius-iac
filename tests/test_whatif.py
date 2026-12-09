"""What-If remediation simulator: engine determinism, toggles, and REST API."""

from itertools import permutations
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.engine.analyzer import analyze_graph, build_graph
from app.engine.finops import NAT_DATA_GB, S3_TIERING_RATE, optimization_for
from app.engine.graph import NodeDraft, finalize_node, node_flags
from app.engine.scenarios import analyze_scenario, get_scenario, load_payload
from app.engine.whatif import (
    APPLIED_KEY,
    TOGGLES,
    WhatIfError,
    Workspace,
    canonical_toggles,
    list_whatif_toggles,
    remediate_node,
    resolved_paths,
    run_whatif,
    simulate_whatif,
    whatif_catalog,
)
from app.main import app
from app.schemas import (
    AnalysisResult,
    Category,
    Exposure,
    GraphEdge,
    GraphNode,
    MetadataValue,
    Relation,
    WhatIfRequest,
)

client = TestClient(app)

LAMBDA_ID = "public-s3-overprivileged-lambda"
K8S_ID = "exposed-k8s-pod-cluster-admin"
RDS_ID = "multi-az-rds-nat-cost-spike"


def _ids(result: AnalysisResult) -> list[str]:
    return [toggle.id for toggle in list_whatif_toggles(result)]


def _by_id(result: AnalysisResult) -> dict[str, GraphNode]:
    return {node.id: node for node in result.nodes}


def _edge_keys(result: AnalysisResult) -> set[tuple[str, str]]:
    return {(edge.source, edge.target) for edge in result.edges}


def _node(
    node_id: str,
    resource_type: str,
    category: Category,
    exposure: Exposure,
    flags: list[str],
    **metadata: MetadataValue,
) -> GraphNode:
    draft = NodeDraft(
        id=node_id,
        label=node_id,
        resource_type=resource_type,
        provider="aws",
        category=category,
        exposure=exposure,
        flags=list(flags),
        metadata=dict(metadata),
    )
    return finalize_node(draft)


def _edge(
    source: str, target: str, relation: Relation = "routes_to", label: str = ""
) -> GraphEdge:
    return GraphEdge(
        source=source,
        target=target,
        relation=relation,
        is_attack_vector=relation != "depends_on",
        label=label or relation,
    )


@pytest.fixture(scope="module")
def synthetic() -> AnalysisResult:
    """Hand-built graph exercising toggles the built-in scenarios do not."""
    nodes = [
        _node(
            "aws_db_instance.pub",
            "aws_db_instance",
            "database",
            "public",
            ["public_database", "unencrypted_storage"],
            instance_class="db.t3.micro",
        ),
        _node(
            "aws_instance.web",
            "aws_instance",
            "compute",
            "public",
            ["public_instance"],
            instance_type="t3.medium",
        ),
        _node("aws_lb.a", "aws_lb", "ingress", "public", ["public_load_balancer"]),
        _node("aws_lb.b", "aws_lb", "ingress", "public", ["public_load_balancer"]),
        _node(
            "aws_security_group.mixed",
            "aws_security_group",
            "network",
            "public",
            ["open_security_group", "public_instance"],
        ),
        _node(
            "k8s:clusterrole:cluster:secret-reader",
            "ClusterRole",
            "k8s_rbac",
            "restricted",
            ["rbac_wildcard", "rbac_secrets_access", "cluster_admin"],
            name="secret-reader",
        ),
        _node("k8s:secret:ns:token", "Secret", "secret", "restricted", []),
        _node(
            "k8s:deployment:ns:a",
            "Deployment",
            "k8s_workload",
            "internal",
            ["missing_network_policy"],
        ),
        _node("k8s:deployment:ns:b", "Deployment", "k8s_workload", "internal", []),
    ]
    edges = [
        _edge("aws_lb.a", "aws_instance.web"),
        _edge("aws_lb.b", "aws_instance.web"),
        _edge("aws_lb.b", "aws_lb.a", "depends_on"),
        _edge("aws_instance.web", "aws_db_instance.pub", "reads"),
        _edge("aws_security_group.mixed", "aws_instance.web", "allows"),
        _edge(
            "k8s:clusterrole:cluster:secret-reader",
            "k8s:secret:ns:token",
            "reads",
            "secrets access",
        ),
        _edge("k8s:deployment:ns:b", "k8s:deployment:ns:a"),
    ]
    return analyze_graph("synthetic", "hybrid", nodes, edges)


# --------------------------------------------------------------------------- #
# Discovery
# --------------------------------------------------------------------------- #


def test_toggle_catalog_ids_are_unique_and_categorized() -> None:
    ids = [spec.id for spec in TOGGLES]
    assert len(ids) == len(set(ids))
    assert {spec.category for spec in TOGGLES} == {"security", "finops", "both"}


@pytest.mark.parametrize(
    ("scenario_id", "expected"),
    [
        (
            LAMBDA_ID,
            {
                "scope-wildcard-iam",
                "require-lambda-sigv4",
                "block-public-s3",
                "graviton-lambda",
                "s3-intelligent-tiering",
            },
        ),
        (
            K8S_ID,
            {
                "attach-network-policy",
                "harden-pod-security",
                "disable-sa-token-automount",
                "restrict-k8s-public-exposure",
                "revoke-cluster-admin",
                "shared-ingress",
            },
        ),
        (
            RDS_ID,
            {"restrict-open-ingress", "waf-on-alb", "rightsize-rds", "consolidate-nat"},
        ),
    ],
)
def test_lists_applicable_toggles_per_scenario(
    scenario_id: str, expected: set[str]
) -> None:
    toggles = list_whatif_toggles(analyze_scenario(scenario_id))
    assert {toggle.id for toggle in toggles} == expected
    for toggle in toggles:
        assert toggle.affected_node_ids == sorted(toggle.affected_node_ids)
        assert toggle.estimated_score_delta <= 0
        assert toggle.estimated_savings_usd >= 0
        if toggle.category == "finops":
            assert toggle.estimated_savings_usd > 0


def test_synthetic_graph_exposes_remaining_toggles(synthetic: AnalysisResult) -> None:
    assert set(_ids(synthetic)) >= {
        "restrict-open-ingress",
        "encrypt-storage",
        "private-database",
        "private-instance",
        "waf-on-alb",
        "attach-network-policy",
        "scope-rbac-secrets",
        "consolidate-alb",
    }


# --------------------------------------------------------------------------- #
# Determinism
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("scenario_id", [LAMBDA_ID, K8S_ID, RDS_ID])
def test_no_toggles_reproduces_baseline(scenario_id: str) -> None:
    baseline = analyze_scenario(scenario_id)
    assert simulate_whatif(baseline, []) == baseline


@pytest.mark.parametrize("scenario_id", [LAMBDA_ID, K8S_ID, RDS_ID])
def test_toggle_order_and_duplicates_are_irrelevant(scenario_id: str) -> None:
    baseline = analyze_scenario(scenario_id)
    ids = _ids(baseline)[:4]
    reference = run_whatif(baseline, ids).model_dump()
    for order in permutations(ids):
        assert run_whatif(baseline, [*order, *order]).model_dump() == reference


def test_simulation_never_mutates_cached_baseline() -> None:
    before = analyze_scenario(K8S_ID).model_dump()
    run_whatif(analyze_scenario(K8S_ID), _ids(analyze_scenario(K8S_ID)))
    assert analyze_scenario(K8S_ID).model_dump() == before


def test_canonical_toggles_rejects_unknown_ids() -> None:
    assert canonical_toggles(["shared-ingress", "restrict-open-ingress"]) == [
        "restrict-open-ingress",
        "shared-ingress",
    ]
    with pytest.raises(WhatIfError, match="bogus"):
        canonical_toggles(["restrict-open-ingress", "bogus"])


# --------------------------------------------------------------------------- #
# Security toggles
# --------------------------------------------------------------------------- #


def test_lambda_remediations_close_every_attack_path() -> None:
    baseline = analyze_scenario(LAMBDA_ID)
    response = run_whatif(
        baseline, ["require-lambda-sigv4", "block-public-s3", "scope-wildcard-iam"]
    )
    assert response.simulated_score < response.baseline_score
    assert response.score_delta == response.simulated_score - response.baseline_score
    assert response.simulated_attack_path_count == 0
    assert response.resolved_path_ids == [p.id for p in baseline.attack_paths]
    nodes = _by_id(response.simulated)
    url = nodes["aws_lambda_function_url.api"]
    assert url.exposure == "restricted"
    assert url.metadata["authorization_type"] == "AWS_IAM"
    assert nodes["aws_s3_bucket_acl.exports"].exposure == "internal"
    policy = nodes["aws_iam_role_policy.lambda_inline"]
    assert node_flags(policy) == []
    assert "iam:*" not in str(policy.metadata["actions"]).split(",")
    assert "*" not in str(policy.metadata["policy_resources"]).split(",")
    edges = _edge_keys(response.simulated)
    escalation = ("aws_iam_role_policy.lambda_inline", "aws_iam_role.lambda_exec")
    assert escalation not in edges
    assert ("aws_s3_bucket_acl.exports", "aws_s3_bucket.exports") not in edges


def test_require_sigv4_alone_lowers_score() -> None:
    baseline = analyze_scenario(LAMBDA_ID)
    simulated = simulate_whatif(baseline, ["require-lambda-sigv4"])
    assert simulated.blast_radius_score < baseline.blast_radius_score
    entry = "aws_lambda_function_url.api"
    assert all(path.nodes[0] != entry for path in simulated.attack_paths)


def test_revoke_cluster_admin_drops_binding_and_cluster_admin_path() -> None:
    baseline = analyze_scenario(K8S_ID)
    response = run_whatif(baseline, ["revoke-cluster-admin"])
    binding = "k8s:clusterrolebinding:cluster:reporting-sa-cluster-admin"
    role = "k8s:clusterrole:cluster:cluster-admin"
    assert (binding, role) not in _edge_keys(response.simulated)
    assert response.resolved_path_ids == ["AP-01"]
    assert response.simulated_attack_path_count == 1
    node = _by_id(response.simulated)[binding]
    assert node.metadata["role_ref"] == "Role/namespaced-read-only"


def test_pod_hardening_toggles_clear_flags_and_token_edge() -> None:
    baseline = analyze_scenario(K8S_ID)
    simulated = simulate_whatif(
        baseline,
        ["harden-pod-security", "disable-sa-token-automount", "attach-network-policy"],
    )
    workload_id = "k8s:deployment:reporting:reporting-api"
    workload = _by_id(simulated)[workload_id]
    assert node_flags(workload) == []
    assert workload.metadata["network_policy"] is True
    assert workload.metadata[APPLIED_KEY] == (
        "attach-network-policy,disable-sa-token-automount,harden-pod-security"
    )
    assert all(e.label != "mounts service account token" for e in simulated.edges)
    assert workload.risk_score < _by_id(baseline)[workload_id].risk_score


def test_k8s_full_remediation_closes_all_paths() -> None:
    baseline = analyze_scenario(K8S_ID)
    response = run_whatif(baseline, _ids(baseline))
    assert response.simulated_attack_path_count == 0
    assert sorted(response.resolved_path_ids) == ["AP-01", "AP-02"]
    assert response.monthly_savings_usd == pytest.approx(18.25)


def test_restrict_ingress_keeps_paths_still_reachable_via_public_alb() -> None:
    baseline = analyze_scenario(RDS_ID)
    response = run_whatif(baseline, ["restrict-open-ingress"])
    group = _by_id(response.simulated)["aws_security_group.db"]
    assert group.exposure == "internal"
    assert group.metadata["ingress_scope"] == "vpc-cidr"
    assert response.resolved_path_ids == ["AP-01"]
    assert response.simulated_attack_path_count == 1


def test_synthetic_security_toggles(synthetic: AnalysisResult) -> None:
    simulated = simulate_whatif(
        synthetic,
        [
            "restrict-open-ingress",
            "private-database",
            "encrypt-storage",
            "waf-on-alb",
            "scope-rbac-secrets",
            "attach-network-policy",
        ],
    )
    nodes = _by_id(simulated)
    mixed = nodes["aws_security_group.mixed"]
    assert node_flags(mixed) == ["public_instance"]
    assert mixed.exposure == "public", "a residual exposing flag keeps it public"
    database = nodes["aws_db_instance.pub"]
    assert database.exposure == "internal"
    assert database.metadata["storage_encrypted"] is True
    assert nodes["aws_lb.a"].exposure == "public"
    assert nodes["aws_lb.a"].metadata["waf_web_acl"] is True
    assert node_flags(nodes["k8s:clusterrole:cluster:secret-reader"]) == []
    edges = _edge_keys(simulated)
    assert ("k8s:clusterrole:cluster:secret-reader", "k8s:secret:ns:token") not in (
        edges
    )
    assert ("k8s:deployment:ns:b", "k8s:deployment:ns:a") not in edges


def test_builtin_cluster_admin_is_not_scopable() -> None:
    assert "scope-rbac-secrets" not in _ids(analyze_scenario(K8S_ID))


def test_private_instance_downgrades_exposure(synthetic: AnalysisResult) -> None:
    nodes = _by_id(simulate_whatif(synthetic, ["private-instance"]))
    assert nodes["aws_instance.web"].exposure == "internal"
    assert nodes["aws_security_group.mixed"].exposure == "public"


# --------------------------------------------------------------------------- #
# FinOps toggles
# --------------------------------------------------------------------------- #


def test_rightsize_rds_matches_finops_hint() -> None:
    baseline = analyze_scenario(RDS_ID)
    primary = _by_id(baseline)["aws_db_instance.primary"]
    expected = optimization_for(primary, baseline.nodes)[1]
    response = run_whatif(baseline, ["rightsize-rds"])
    assert response.monthly_savings_usd == pytest.approx(expected, abs=0.01)
    assert response.score_delta == 0
    node = _by_id(response.simulated)[primary.id]
    assert node.metadata["instance_class"] == "db.r6g.xlarge"
    simulated_savings = response.simulated.finops.potential_savings_usd
    assert simulated_savings < baseline.finops.potential_savings_usd


def test_consolidate_nat_merges_gateways_and_releases_eips() -> None:
    baseline = analyze_scenario(RDS_ID)
    response = run_whatif(baseline, ["consolidate-nat"])
    nodes = _by_id(response.simulated)
    assert "aws_nat_gateway.az[0]" in nodes
    assert "aws_eip.nat[0]" in nodes
    for gone in ("aws_nat_gateway.az[1]", "aws_nat_gateway.az[2]", "aws_eip.nat[1]"):
        assert gone not in nodes
    survivor = nodes["aws_nat_gateway.az[0]"]
    assert survivor.metadata["data_processed_gb"] == pytest.approx(3 * NAT_DATA_GB)
    assert survivor.metadata["consolidated_count"] == 3
    assert response.monthly_savings_usd == pytest.approx(73.0)
    for edge in response.simulated.edges:
        assert edge.source in nodes and edge.target in nodes
        assert edge.source != edge.target


def test_consolidate_alb_rewires_redundant_load_balancers(
    synthetic: AnalysisResult,
) -> None:
    response = run_whatif(synthetic, ["consolidate-alb"])
    assert "aws_lb.b" not in _by_id(response.simulated)
    assert response.monthly_savings_usd > 0
    edges = _edge_keys(response.simulated)
    assert ("aws_lb.a", "aws_instance.web") in edges
    assert ("aws_lb.a", "aws_lb.a") not in edges


def test_graviton_and_tiering_savings() -> None:
    baseline = analyze_scenario(LAMBDA_ID)
    toggles = {t.id: t for t in list_whatif_toggles(baseline)}
    bucket_cost = _by_id(baseline)["aws_s3_bucket.exports"].monthly_cost_usd
    tiering = toggles["s3-intelligent-tiering"].estimated_savings_usd
    assert tiering == pytest.approx(bucket_cost * S3_TIERING_RATE, abs=0.01)
    simulated = simulate_whatif(baseline, ["graviton-lambda", "s3-intelligent-tiering"])
    nodes = _by_id(simulated)
    assert nodes["aws_lambda_function.api"].metadata["architecture"] == "arm64"
    assert optimization_for(nodes["aws_s3_bucket.exports"], simulated.nodes)[1] == 0
    assert "graviton-lambda" not in _ids(simulated)
    assert "s3-intelligent-tiering" not in _ids(simulated)


def test_shared_ingress_is_security_and_finops() -> None:
    baseline = analyze_scenario(K8S_ID)
    toggles = {t.id: t for t in list_whatif_toggles(baseline)}
    assert toggles["shared-ingress"].category == "both"
    assert toggles["shared-ingress"].estimated_savings_usd == pytest.approx(18.25)
    simulated = simulate_whatif(baseline, ["shared-ingress"])
    service = _by_id(simulated)["k8s:service:reporting:reporting-api"]
    assert service.metadata["service_type"] == "ClusterIP"
    assert service.exposure == "internal"
    assert service.category == "network"
    assert service.monthly_cost_usd == 0.0


# --------------------------------------------------------------------------- #
# Helpers & response shape
# --------------------------------------------------------------------------- #


def test_simulate_accepts_bare_graph() -> None:
    baseline = analyze_scenario(K8S_ID)
    graph = build_graph(baseline.nodes, baseline.edges)
    simulated = simulate_whatif(
        graph,
        ["revoke-cluster-admin"],
        scenario_name="graph-input",
        source_format="kubernetes_yaml",
    )
    assert simulated.scenario_name == "graph-input"
    assert simulated.source_format == "kubernetes_yaml"
    expected = simulate_whatif(baseline, ["revoke-cluster-admin"])
    assert simulated == expected.model_copy(update={"scenario_name": "graph-input"})


def test_run_whatif_ignores_inapplicable_known_toggles() -> None:
    baseline = analyze_scenario(K8S_ID)
    response = run_whatif(baseline, ["rightsize-rds", "revoke-cluster-admin"])
    assert response.active_toggles == ["revoke-cluster-admin"]
    with pytest.raises(WhatIfError):
        run_whatif(baseline, ["not-a-toggle"])


def test_whatif_catalog_summarizes_baseline() -> None:
    baseline = analyze_scenario(RDS_ID)
    catalog = whatif_catalog(baseline)
    assert catalog.baseline_score == baseline.blast_radius_score
    assert catalog.baseline_attack_path_count == len(baseline.attack_paths)
    total = baseline.finops.total_monthly_cost_usd
    assert catalog.baseline_monthly_cost_usd == total
    assert [t.id for t in catalog.available_toggles] == _ids(baseline)


def test_resolved_paths_tracks_surviving_subchains() -> None:
    baseline = analyze_scenario(RDS_ID)
    assert resolved_paths(baseline, baseline) == []
    empty = baseline.model_copy(update={"attack_paths": []})
    assert resolved_paths(baseline, empty) == [p.id for p in baseline.attack_paths]


def test_remediate_node_accumulates_applied_toggles() -> None:
    node = _node("n", "aws_instance", "compute", "public", ["public_instance"])
    once = remediate_node(node, "b-toggle", remove_flags=frozenset({"public_instance"}))
    again = remediate_node(remediate_node(once, "a-toggle"), "b-toggle")
    assert again.metadata[APPLIED_KEY] == "a-toggle,b-toggle"
    assert node_flags(again) == []
    assert again.risk_score < node.risk_score


def test_workspace_merge_drops_self_loops_and_duplicates() -> None:
    nodes = [
        _node(name, "aws_lb", "ingress", "internal", []) for name in ("a", "b", "c")
    ]
    edges = [_edge("a", "b"), _edge("b", "a"), _edge("a", "c"), _edge("b", "c")]
    ws = Workspace.of(nodes, edges)
    ws.merge_into("a", ["b"])
    assert sorted(ws.edges) == [("a", "c")]
    assert sorted(ws.nodes) == ["a", "c"]


@pytest.mark.parametrize("body", [{}, {"scenario_id": K8S_ID, "payload": "x"}])
def test_whatif_request_requires_exactly_one_source(body: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        WhatIfRequest.model_validate(body).source()


# --------------------------------------------------------------------------- #
# REST API
# --------------------------------------------------------------------------- #


def test_api_whatif_scenario_mode() -> None:
    response = client.post(
        "/api/v1/whatif",
        json={
            "scenario_id": K8S_ID,
            "active_toggles": ["shared-ingress", "revoke-cluster-admin"],
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["active_toggles"] == ["revoke-cluster-admin", "shared-ingress"]
    assert body["simulated_score"] < body["baseline_score"]
    assert body["score_delta"] == body["simulated_score"] - body["baseline_score"]
    assert body["monthly_savings_usd"] == pytest.approx(18.25)
    assert body["simulated_monthly_cost_usd"] == pytest.approx(
        body["baseline_monthly_cost_usd"] - 18.25
    )
    assert "AP-01" in body["resolved_path_ids"]
    assert body["simulated"]["scenario_name"] == K8S_ID
    available = {t["id"] for t in body["available_toggles"]}
    assert available == set(_ids(analyze_scenario(K8S_ID)))


def test_api_whatif_payload_mode_matches_scenario_mode() -> None:
    toggles = ["require-lambda-sigv4", "graviton-lambda"]
    by_scenario = client.post(
        "/api/v1/whatif", json={"scenario_id": LAMBDA_ID, "active_toggles": toggles}
    ).json()
    by_payload = client.post(
        "/api/v1/whatif",
        json={
            "payload": load_payload(get_scenario(LAMBDA_ID)),
            "format": "terraform_json",
            "scenario_name": LAMBDA_ID,
            "active_toggles": list(reversed(toggles)),
        },
    )
    assert by_payload.status_code == 200
    assert by_payload.json() == by_scenario


def test_api_whatif_without_toggles_returns_baseline() -> None:
    body = client.post("/api/v1/whatif", json={"scenario_id": RDS_ID}).json()
    assert body["active_toggles"] == []
    assert body["score_delta"] == 0
    assert body["monthly_savings_usd"] == 0
    assert body["resolved_path_ids"] == []


@pytest.mark.parametrize(
    ("body", "detail"),
    [
        ({}, "exactly one"),
        ({"scenario_id": K8S_ID, "payload": "{}"}, "exactly one"),
        ({"scenario_id": K8S_ID, "active_toggles": ["nope"]}, "unknown what-if"),
        ({"payload": "{not json", "format": "auto"}, "invalid JSON"),
    ],
)
def test_api_whatif_rejects_bad_requests(body: dict[str, Any], detail: str) -> None:
    response = client.post("/api/v1/whatif", json=body)
    assert response.status_code == 400
    assert detail in response.json()["detail"]


def test_api_whatif_unknown_scenario_is_404() -> None:
    response = client.post("/api/v1/whatif", json={"scenario_id": "unknown"})
    assert response.status_code == 404
    assert client.get("/api/v1/scenarios/unknown/whatif").status_code == 404


def test_api_whatif_validates_toggle_list() -> None:
    too_many = {"scenario_id": K8S_ID, "active_toggles": ["x"] * 65}
    assert client.post("/api/v1/whatif", json=too_many).status_code == 422
    blank = {"scenario_id": K8S_ID, "active_toggles": [""]}
    assert client.post("/api/v1/whatif", json=blank).status_code == 422


def test_api_scenario_whatif_catalog() -> None:
    response = client.get(f"/api/v1/scenarios/{RDS_ID}/whatif")
    assert response.status_code == 200
    body = response.json()
    baseline = analyze_scenario(RDS_ID)
    assert body["baseline_score"] == baseline.blast_radius_score
    assert body["baseline_attack_path_count"] == len(baseline.attack_paths)
    toggles = {t["id"]: t for t in body["available_toggles"]}
    assert toggles["rightsize-rds"]["category"] == "finops"
    assert toggles["rightsize-rds"]["affected_node_ids"] == ["aws_db_instance.primary"]
    assert toggles["restrict-open-ingress"]["estimated_score_delta"] < 0
