"""End-to-end tests: built-in scenarios parsed through the real engine."""

import pytest

from app.engine.graph import node_flags
from app.engine.k8s_parser import k8s_id
from app.engine.scenarios import (
    SCENARIOS,
    UnknownScenarioError,
    analyze_scenario,
    get_scenario,
    list_scenarios,
)
from app.schemas import AnalysisResult

RAG_ID = "rag-vectordb-bedrock-vertex"
OIDC_ID = "unencrypted-tfstate-wildcard-oidc"
GPU_ID = "k8s-gpu-inference-finops-spike"


def test_catalog_lists_six_live_scenarios() -> None:
    catalog = list_scenarios()
    assert [s.id for s in catalog] == [
        "public-s3-overprivileged-lambda",
        "exposed-k8s-pod-cluster-admin",
        "multi-az-rds-nat-cost-spike",
        RAG_ID,
        OIDC_ID,
        GPU_ID,
    ]
    for summary in catalog:
        assert summary.attack_path_count >= 1
        assert summary.blast_radius_score >= 50
        assert summary.monthly_cost_usd > 0


def _flags(result: AnalysisResult, node_id: str) -> list[str]:
    node = next(n for n in result.nodes if n.id == node_id)
    return node_flags(node)


def test_rag_scenario_pivots_from_open_api_to_vertex_admin() -> None:
    result = analyze_scenario(RAG_ID)
    assert result.source_format == "terraform_json"
    providers = {node.provider for node in result.nodes}
    assert providers == {"aws", "gcp"}
    route = "aws_apigatewayv2_route.query"
    assert _flags(result, route) == ["unauthenticated_api_route"]
    assert _flags(result, "aws_opensearch_domain.vectors") == [
        "public_vector_db",
        "unencrypted_vector_db",
    ]
    assert "broad_ai_model_access" in _flags(result, "aws_iam_role_policy.rag_inline")
    federation = "google_service_account_iam_member.aws_federation"
    assert _flags(result, federation) == ["wildcard_workload_identity"]
    corpus = "google_storage_bucket.rag_corpus"
    path = next(p for p in result.attack_paths if p.nodes[-1] == corpus)
    assert path.nodes[0] == route
    assert path.nodes[3:6] == [
        "aws_iam_role.rag_orchestrator",
        "google_service_account.vertex_rag",
        "google_project_iam_member.corpus_admin",
    ]
    assert "roles/storage.objectViewer" in path.remediation_terraform
    assert "google_project_iam_member" in path.remediation_opa_rego
    vector = next(
        p for p in result.attack_paths if p.nodes[-1] == "aws_opensearch_domain.vectors"
    )
    assert vector.severity == "critical"
    assert "vpc_options" in vector.remediation_terraform
    assert result.blast_radius_score == 100
    assert result.finops.total_monthly_cost_usd == pytest.approx(843.02, abs=0.05)
    drivers = result.finops.top_cost_drivers
    assert drivers[0].node_id == "aws_opensearch_domain.vectors"


def test_oidc_scenario_flags_wildcard_trust_and_unprotected_state() -> None:
    result = analyze_scenario(OIDC_ID)
    role = "aws_iam_role.github_deploy"
    assert _flags(result, role) == ["wildcard_oidc_trust"]
    node = next(n for n in result.nodes if n.id == role)
    assert node.exposure == "public"
    assert node.metadata["github_oidc_subjects"] == "repo:acme-corp/*"
    assert _flags(result, "aws_s3_bucket.tfstate") == [
        "unencrypted_state_bucket",
        "unversioned_state_bucket",
    ]
    assert _flags(result, "aws_s3_bucket.tfstate_staging") == []
    targets = {path.nodes[-1] for path in result.attack_paths}
    assert {
        "aws_s3_bucket.tfstate",
        "aws_dynamodb_table.tf_locks",
        "aws_kms_key.platform",
        "aws_secretsmanager_secret.deploy_token",
        "aws_iam_role.platform_admin",
    } <= targets
    assert all(path.nodes[0] == role for path in result.attack_paths)
    state_path = next(
        p for p in result.attack_paths if p.nodes[-1] == "aws_s3_bucket.tfstate"
    )
    assert state_path.severity == "critical"
    assert "repo:acme/infra-live:environment:production" in (
        state_path.remediation_terraform
    )
    assert 'sse_algorithm     = "aws:kms"' in state_path.remediation_terraform
    assert result.blast_radius_score == 100


def test_gpu_scenario_prices_the_a100_spike_and_reaches_secrets() -> None:
    result = analyze_scenario(GPU_ID)
    inference = k8s_id("Deployment", "ml-serving", "llm-inference")
    embeddings = k8s_id("Deployment", "ml-serving", "embeddings-worker")
    assert "gpu_overprovisioned" in _flags(result, inference)
    assert "privileged_container" in _flags(result, inference)
    assert _flags(result, embeddings) == []
    nodes = {node.id: node for node in result.nodes}
    assert nodes[inference].metadata["gpu_model"] == "a100"
    assert nodes[inference].metadata["gpu_per_pod"] == 4
    assert nodes[embeddings].metadata["autoscaled"] is True
    assert nodes[inference].monthly_cost_usd == pytest.approx(74059.68, abs=0.05)
    finops = result.finops
    assert finops.top_cost_drivers[0].node_id == inference
    assert "24x A100" in finops.top_cost_drivers[0].optimization_hint
    assert finops.total_monthly_cost_usd == pytest.approx(75395.11, abs=0.05)
    assert finops.potential_savings_usd == pytest.approx(29642.12, abs=0.05)
    payments = k8s_id("Secret", "payments", "stripe-api-key")
    path = next(p for p in result.attack_paths if p.nodes[-1] == payments)
    assert path.nodes[0] == k8s_id("Ingress", "ml-serving", "llm-gateway")
    assert k8s_id("ClusterRole", "cluster", "secret-reader") in path.nodes
    assert "kind: HorizontalPodAutoscaler" in path.remediation_k8s
    assert "nvidia.com/gpu" in path.remediation_opa_rego


def test_lambda_scenario_paths_reach_data_and_identity() -> None:
    result = analyze_scenario("public-s3-overprivileged-lambda")
    assert result.source_format == "terraform_json"
    targets = {path.nodes[-1] for path in result.attack_paths}
    assert {
        "aws_s3_bucket.exports",
        "module.data.aws_secretsmanager_secret.db",
        "module.data.aws_db_instance.orders",
    } <= targets
    url_paths = [p for p in result.attack_paths if p.nodes[0].endswith("url.api")]
    assert url_paths and all(p.severity == "critical" for p in url_paths)
    assert all("aws_iam_role.lambda_exec" in p.nodes for p in url_paths)
    assert 'authorization_type = "AWS_IAM"' in url_paths[0].remediation_terraform
    assert "aws_lambda_function_url" in url_paths[0].remediation_opa_rego
    assert result.blast_radius_score >= 80
    assert result.finops.total_monthly_cost_usd == pytest.approx(311.09, abs=0.05)


def test_k8s_scenario_reaches_production_secret_via_cluster_admin() -> None:
    result = analyze_scenario("exposed-k8s-pod-cluster-admin")
    assert result.source_format == "kubernetes_yaml"
    prod_secret = k8s_id("Secret", "production", "orders-db-credentials")
    cluster_admin = k8s_id("ClusterRole", "cluster", "cluster-admin")
    path = next(p for p in result.attack_paths if p.nodes[-1] == prod_secret)
    assert path.nodes[0] == k8s_id("Ingress", "reporting", "reporting-public")
    assert cluster_admin in path.nodes
    assert path.severity == "critical"
    assert 'roleRef.name == "cluster-admin"' in path.remediation_opa_rego
    assert "kind: NetworkPolicy" in path.remediation_k8s
    impact = result.blast_impacts[k8s_id("Deployment", "reporting", "reporting-api")]
    assert prod_secret in impact.critical_assets_reached
    assert result.finops.total_monthly_cost_usd == pytest.approx(76.79, abs=0.05)


def test_cost_spike_scenario_combines_blast_radius_and_finops() -> None:
    result = analyze_scenario("multi-az-rds-nat-cost-spike")
    finops = result.finops
    assert finops.top_cost_drivers[0].node_id == "aws_db_instance.primary"
    assert "db.r6g.xlarge" in finops.top_cost_drivers[0].optimization_hint
    assert finops.total_monthly_cost_usd > 3000
    assert finops.potential_savings_usd > 2000
    nat_nodes = [n for n in result.nodes if n.resource_type == "aws_nat_gateway"]
    assert len(nat_nodes) == 3
    db_path = next(
        p for p in result.attack_paths if p.nodes[-1] == "aws_db_instance.primary"
    )
    assert db_path.nodes == ["aws_security_group.db", "aws_db_instance.primary"]
    assert db_path.severity == "critical"
    secret_path = next(
        p
        for p in result.attack_paths
        if p.nodes[-1] == "aws_secretsmanager_secret.db_master"
    )
    assert secret_path.nodes[0] == "aws_security_group.alb"
    assert "aws_instance.app" in secret_path.nodes
    assert "aws_route_table.legacy" not in {n.id for n in result.nodes}


def test_analysis_is_deterministic() -> None:
    for scenario in SCENARIOS:
        first = analyze_scenario(scenario.id).model_dump_json()
        analyze_scenario.cache_clear()
        assert analyze_scenario(scenario.id).model_dump_json() == first


def test_unknown_scenario_raises() -> None:
    with pytest.raises(UnknownScenarioError):
        get_scenario("nope")
