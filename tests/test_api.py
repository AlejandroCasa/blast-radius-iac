"""REST API tests for /api/v1 scenario, analyze, and simulate endpoints."""

from fastapi.testclient import TestClient

from app.engine.scenarios import get_scenario, load_payload
from app.main import app

client = TestClient(app)


def test_list_scenarios() -> None:
    response = client.get("/api/v1/scenarios")
    assert response.status_code == 200
    payload = response.json()
    assert len(payload) == 3
    assert {"id", "blast_radius_score", "monthly_cost_usd"} <= set(payload[0])


def test_get_scenario_and_404() -> None:
    response = client.get("/api/v1/scenarios/exposed-k8s-pod-cluster-admin")
    assert response.status_code == 200
    body = response.json()
    assert body["source_format"] == "kubernetes_yaml"
    assert body["attack_paths"]
    assert client.get("/api/v1/scenarios/unknown").status_code == 404


def test_analyze_auto_detects_terraform_plan() -> None:
    payload = load_payload(get_scenario("multi-az-rds-nat-cost-spike"))
    response = client.post(
        "/api/v1/analyze", json={"payload": payload, "scenario_name": "pr-1234"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["source_format"] == "terraform_json"
    assert body["scenario_name"] == "pr-1234"
    assert body["finops"]["total_monthly_cost_usd"] > 3000


def test_analyze_explicit_kubernetes_format() -> None:
    payload = load_payload(get_scenario("exposed-k8s-pod-cluster-admin"))
    response = client.post(
        "/api/v1/analyze", json={"payload": payload, "format": "kubernetes_yaml"}
    )
    assert response.status_code == 200
    assert response.json()["scenario_name"] == "custom-plan"


def test_analyze_rejects_invalid_payloads() -> None:
    assert client.post("/api/v1/analyze", json={"payload": ""}).status_code == 422
    assert client.post("/api/v1/analyze", json={"format": "hcl"}).status_code == 422
    blank = client.post("/api/v1/analyze", json={"payload": "   "})
    assert blank.status_code == 400
    broken = client.post("/api/v1/analyze", json={"payload": "{not json"})
    assert broken.status_code == 400
    assert "invalid JSON" in broken.json()["detail"]
    wrong = client.post(
        "/api/v1/analyze",
        json={"payload": '{"a": 1}', "format": "terraform_json"},
    )
    assert wrong.status_code == 400
    nothing = client.post("/api/v1/analyze", json={"payload": "kind: ConfigMap"})
    assert nothing.status_code == 400


def test_simulate_node_blast_radius() -> None:
    url = (
        "/api/v1/scenarios/public-s3-overprivileged-lambda/simulate/"
        "aws_lambda_function_url.api"
    )
    response = client.post(url)
    assert response.status_code == 200
    impact = response.json()
    assert impact["origin_node_id"] == "aws_lambda_function_url.api"
    assert "aws_iam_role.lambda_exec" in impact["affected_node_ids"]
    assert impact["blast_radius_score"] > 50


def test_simulate_module_and_k8s_node_ids() -> None:
    module_node = client.post(
        "/api/v1/scenarios/public-s3-overprivileged-lambda/simulate/"
        "module.data.aws_db_instance.orders"
    )
    assert module_node.status_code == 200
    k8s_node = client.post(
        "/api/v1/scenarios/exposed-k8s-pod-cluster-admin/simulate/"
        "k8s:deployment:reporting:reporting-api"
    )
    assert k8s_node.status_code == 200
    assert k8s_node.json()["critical_assets_reached"]


def test_simulate_unknown_scenario_or_node() -> None:
    base = "/api/v1/scenarios"
    assert client.post(f"{base}/nope/simulate/x").status_code == 404
    missing = client.post(f"{base}/multi-az-rds-nat-cost-spike/simulate/aws_x.y")
    assert missing.status_code == 404
    assert "unknown node" in missing.json()["detail"]
