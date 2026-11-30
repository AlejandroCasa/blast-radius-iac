"""End-to-end tests: built-in scenarios parsed through the real engine."""

import pytest

from app.engine.k8s_parser import k8s_id
from app.engine.scenarios import (
    SCENARIOS,
    UnknownScenarioError,
    analyze_scenario,
    get_scenario,
    list_scenarios,
)


def test_catalog_lists_three_live_scenarios() -> None:
    catalog = list_scenarios()
    assert [s.id for s in catalog] == [
        "public-s3-overprivileged-lambda",
        "exposed-k8s-pod-cluster-admin",
        "multi-az-rds-nat-cost-spike",
    ]
    for summary in catalog:
        assert summary.attack_path_count >= 1
        assert summary.blast_radius_score >= 50
        assert summary.monthly_cost_usd > 0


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
