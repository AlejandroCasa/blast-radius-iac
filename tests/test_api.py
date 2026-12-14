"""REST API tests for /api/v1 scenario, analyze, simulate, snapshot, diff."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.engine.scenarios import get_scenario, load_payload
from app.main import app
from app.store import SnapshotStore, get_snapshot_store

client = TestClient(app)

TF_ID = "multi-az-rds-nat-cost-spike"
LAMBDA_ID = "public-s3-overprivileged-lambda"


@pytest.fixture
def store(tmp_path: Path) -> Iterator[SnapshotStore]:
    snapshot_store = SnapshotStore(tmp_path / "api.db")
    snapshot_store.initialize()
    app.dependency_overrides[get_snapshot_store] = lambda: snapshot_store
    try:
        yield snapshot_store
    finally:
        app.dependency_overrides.pop(get_snapshot_store, None)


def _payload(scenario_id: str) -> str:
    return load_payload(get_scenario(scenario_id))


def _create(scenario_id: str, name: str = "snap") -> dict[str, Any]:
    response = client.post(
        "/api/v1/snapshots",
        json={"payload": _payload(scenario_id), "scenario_name": name},
    )
    assert response.status_code == 201
    body: dict[str, Any] = response.json()
    return body


def test_list_scenarios() -> None:
    response = client.get("/api/v1/scenarios")
    assert response.status_code == 200
    payload = response.json()
    assert len(payload) == 6
    assert {"id", "blast_radius_score", "monthly_cost_usd"} <= set(payload[0])
    formats = {item["id"]: item["source_format"] for item in payload}
    assert formats["rag-vectordb-bedrock-vertex"] == "terraform_json"
    assert formats["k8s-gpu-inference-finops-spike"] == "kubernetes_yaml"


@pytest.mark.parametrize(
    "scenario_id",
    [
        "rag-vectordb-bedrock-vertex",
        "unencrypted-tfstate-wildcard-oidc",
        "k8s-gpu-inference-finops-spike",
    ],
)
def test_new_scenarios_are_served(scenario_id: str) -> None:
    response = client.get(f"/api/v1/scenarios/{scenario_id}")
    assert response.status_code == 200
    body = response.json()
    assert body["scenario_name"] == scenario_id
    assert body["attack_paths"]
    assert body["finops"]["total_monthly_cost_usd"] > 0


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


# --------------------------------------------------------------------------- #
# Snapshots
# --------------------------------------------------------------------------- #


@pytest.mark.usefixtures("store")
def test_create_snapshot_persists_and_dedupes() -> None:
    created = _create(TF_ID, "pr-7")
    assert created["id"].startswith("snap-")
    assert len(created["payload_sha256"]) == 64
    assert created["scenario_name"] == "pr-7"
    assert created["source_format"] == "terraform_json"
    assert created["result"]["finops"]["total_monthly_cost_usd"] > 3000
    duplicate = client.post(
        "/api/v1/snapshots",
        json={"payload": _payload(TF_ID), "scenario_name": "pr-8"},
    )
    assert duplicate.status_code == 200
    assert duplicate.json()["id"] == created["id"]
    assert duplicate.json()["scenario_name"] == "pr-7"


@pytest.mark.usefixtures("store")
def test_create_snapshot_rejects_invalid_payloads() -> None:
    assert client.post("/api/v1/snapshots", json={"payload": ""}).status_code == 422
    broken = client.post("/api/v1/snapshots", json={"payload": "{not json"})
    assert broken.status_code == 400
    assert client.get("/api/v1/snapshots").json() == []


@pytest.mark.usefixtures("store")
def test_list_and_get_snapshots() -> None:
    first = _create(TF_ID)
    second = _create(LAMBDA_ID)
    listed = client.get("/api/v1/snapshots").json()
    assert [item["id"] for item in listed] == [second["id"], first["id"]]
    assert "result" not in listed[0]
    limited = client.get("/api/v1/snapshots", params={"limit": 1}).json()
    assert [item["id"] for item in limited] == [second["id"]]
    assert client.get("/api/v1/snapshots", params={"limit": 0}).status_code == 422
    fetched = client.get(f"/api/v1/snapshots/{first['id']}")
    assert fetched.status_code == 200
    assert fetched.json() == first


@pytest.mark.usefixtures("store")
def test_get_unknown_snapshot_returns_404() -> None:
    response = client.get("/api/v1/snapshots/snap-missing")
    assert response.status_code == 404
    assert "unknown snapshot" in response.json()["detail"]


# --------------------------------------------------------------------------- #
# Diff
# --------------------------------------------------------------------------- #


@pytest.mark.usefixtures("store")
def test_diff_by_snapshot_ids() -> None:
    base = _create(TF_ID)
    head = _create(LAMBDA_ID)
    response = client.post(
        "/api/v1/diff",
        json={"base_snapshot_id": base["id"], "head_snapshot_id": head["id"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["base_snapshot_id"] == base["id"]
    assert body["head_snapshot_id"] == head["id"]
    assert body["base"] == base["result"]
    diff = body["diff"]
    assert diff["blast_radius_delta"] == (
        head["blast_radius_score"] - base["blast_radius_score"]
    )
    assert diff["finops_delta_usd"] == round(
        head["monthly_cost_usd"] - base["monthly_cost_usd"], 2
    )
    assert len(diff["new_attack_paths"]) == head["attack_path_count"]
    assert diff["status"] in {"improved", "regressed", "unchanged"}


@pytest.mark.usefixtures("store")
def test_diff_inline_payloads() -> None:
    payload = _payload(LAMBDA_ID)
    response = client.post(
        "/api/v1/diff",
        json={
            "base_payload": payload,
            "head_payload": payload,
            "base_format": "terraform_json",
            "base_name": "main",
            "head_name": "pr-9",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["base_snapshot_id"] is None
    assert body["base"]["scenario_name"] == "main"
    assert body["head"]["scenario_name"] == "pr-9"
    assert body["diff"]["status"] == "unchanged"
    assert body["diff"]["persisting_attack_paths"]


@pytest.mark.usefixtures("store")
def test_diff_unknown_snapshot_returns_404() -> None:
    base = _create(TF_ID)
    response = client.post(
        "/api/v1/diff",
        json={"base_snapshot_id": base["id"], "head_snapshot_id": "snap-missing"},
    )
    assert response.status_code == 404
    assert "snap-missing" in response.json()["detail"]


@pytest.mark.usefixtures("store")
@pytest.mark.parametrize(
    "body",
    [
        {},
        {"base_snapshot_id": "snap-a"},
        {"base_payload": "{}"},
        {"base_snapshot_id": "snap-a", "head_payload": "{}"},
        {"base_snapshot_id": "a", "head_snapshot_id": "b", "base_payload": "{}"},
    ],
)
def test_diff_rejects_ambiguous_or_incomplete_requests(body: dict[str, str]) -> None:
    response = client.post("/api/v1/diff", json=body)
    assert response.status_code == 400
    assert "supply" in response.json()["detail"]


# --------------------------------------------------------------------------- #
# HCL2 + hybrid
# --------------------------------------------------------------------------- #

FIXTURES = Path(__file__).parent / "fixtures"
TF_HCL = (FIXTURES / "irsa_stack.tf").read_text(encoding="utf-8")
K8S_YAML = (FIXTURES / "irsa_stack.yaml").read_text(encoding="utf-8")
ORDERS_SA = "k8s:serviceaccount:prod:orders-api"


def _envelope() -> str:
    return json.dumps({"terraform": TF_HCL, "kubernetes": K8S_YAML})


def test_analyze_hybrid_endpoint_links_layers() -> None:
    response = client.post(
        "/api/v1/analyze/hybrid",
        json={"terraform_payload": TF_HCL, "kubernetes_payload": K8S_YAML},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["source_format"] == "hybrid"
    assert body["scenario_name"] == "hybrid-stack"
    irsa = [e for e in body["edges"] if e["label"] == "IRSA assumes IAM role"]
    assert {(e["source"], e["target"]) for e in irsa} >= {
        (ORDERS_SA, "aws_iam_role.orders_irsa")
    }
    assert any(
        ORDERS_SA in path["nodes"] and "aws_iam_role.orders_irsa" in path["nodes"]
        for path in body["attack_paths"]
    )


def test_analyze_hybrid_endpoint_accepts_json_plan_layer() -> None:
    response = client.post(
        "/api/v1/analyze/hybrid",
        json={
            "terraform_payload": _payload(LAMBDA_ID),
            "kubernetes_payload": K8S_YAML,
            "terraform_format": "terraform_json",
            "scenario_name": "pr-42",
        },
    )
    assert response.status_code == 200
    assert response.json()["scenario_name"] == "pr-42"


def test_analyze_hybrid_endpoint_rejects_invalid_input() -> None:
    url = "/api/v1/analyze/hybrid"
    missing = client.post(url, json={"terraform_payload": TF_HCL})
    assert missing.status_code == 422
    bad_format = client.post(
        url,
        json={
            "terraform_payload": TF_HCL,
            "kubernetes_payload": K8S_YAML,
            "terraform_format": "hcl",
        },
    )
    assert bad_format.status_code == 422
    broken = client.post(
        url,
        json={"terraform_payload": 'resource "a" {', "kubernetes_payload": K8S_YAML},
    )
    assert broken.status_code == 400
    assert "HCL syntax error" in broken.json()["detail"]


def test_analyze_auto_detects_hcl_and_hybrid_envelope() -> None:
    hcl = client.post("/api/v1/analyze", json={"payload": TF_HCL})
    assert hcl.status_code == 200
    assert hcl.json()["source_format"] == "terraform_hcl"
    explicit = client.post(
        "/api/v1/analyze", json={"payload": TF_HCL, "format": "terraform_hcl"}
    )
    assert explicit.json() == hcl.json()
    hybrid = client.post("/api/v1/analyze", json={"payload": _envelope()})
    assert hybrid.status_code == 200
    assert hybrid.json()["source_format"] == "hybrid"
    invalid = client.post(
        "/api/v1/analyze", json={"payload": '{"a": 1}', "format": "hybrid"}
    )
    assert invalid.status_code == 400


@pytest.mark.usefixtures("store")
def test_hybrid_and_hcl_snapshots_diff() -> None:
    base = client.post(
        "/api/v1/snapshots", json={"payload": TF_HCL, "scenario_name": "tf-only"}
    )
    head = client.post(
        "/api/v1/snapshots", json={"payload": _envelope(), "scenario_name": "hybrid"}
    )
    assert base.status_code == head.status_code == 201
    assert base.json()["source_format"] == "terraform_hcl"
    assert head.json()["source_format"] == "hybrid"
    response = client.post(
        "/api/v1/diff",
        json={
            "base_snapshot_id": base.json()["id"],
            "head_snapshot_id": head.json()["id"],
        },
    )
    assert response.status_code == 200
    diff = response.json()["diff"]
    added_edges = {(e["source"], e["target"]) for e in diff["added_edges"]}
    assert (ORDERS_SA, "aws_iam_role.orders_irsa") in added_edges
    assert diff["new_attack_paths"]
    inline = client.post(
        "/api/v1/diff",
        json={
            "base_payload": TF_HCL,
            "head_payload": _envelope(),
            "head_format": "hybrid",
        },
    )
    assert inline.status_code == 200
    assert inline.json()["diff"] == diff


@pytest.mark.usefixtures("store")
def test_diff_inline_invalid_payload_returns_400() -> None:
    response = client.post(
        "/api/v1/diff",
        json={"base_payload": "{not json", "head_payload": _payload(TF_ID)},
    )
    assert response.status_code == 400
    assert "invalid JSON" in response.json()["detail"]


def test_diff_sample_returns_before_after_pr_pair() -> None:
    response = client.get("/api/v1/diff/sample")
    assert response.status_code == 200
    sample = response.json()
    assert sample["base_format"] == "kubernetes_yaml"
    assert sample["head_format"] == "kubernetes_yaml"
    assert sample["base_name"] != sample["head_name"]
    assert sample["base_payload"] == load_payload(
        get_scenario("exposed-k8s-pod-cluster-admin")
    )
    assert "billing-export" in sample["head_payload"]


@pytest.mark.usefixtures("store")
def test_diff_sample_shows_resolved_and_introduced_paths() -> None:
    sample = client.get("/api/v1/diff/sample").json()
    response = client.post(
        "/api/v1/diff",
        json={
            key: sample[key]
            for key in (
                "base_payload",
                "head_payload",
                "base_format",
                "head_format",
                "base_name",
                "head_name",
            )
        },
    )
    assert response.status_code == 200
    diff = response.json()["diff"]
    resolved = diff["resolved_attack_paths"]
    assert any(path["severity"] == "critical" for path in resolved)
    assert diff["new_attack_paths"]
    assert diff["persisting_attack_paths"]
    assert diff["finops_delta_usd"] != 0
    assert diff["blast_radius_delta"] < 0
    assert diff["status"] == "regressed"
    assert diff["added_nodes"] and diff["removed_nodes"] and diff["changed_nodes"]


# --------------------------------------------------------------------------- #
# PR Security & FinOps Brief
# --------------------------------------------------------------------------- #

BRIEF_KEYS = {
    "filename",
    "title",
    "mode",
    "markdown",
    "blast_radius_score",
    "monthly_cost_usd",
    "svg_source",
    "svg_markup",
}
DIFF_SAMPLE_KEYS = (
    "base_payload",
    "head_payload",
    "base_format",
    "head_format",
    "base_name",
    "head_name",
)


def _brief(body: dict[str, Any]) -> dict[str, Any]:
    response = client.post("/api/v1/brief", json=body)
    assert response.status_code == 200, response.text
    payload: dict[str, Any] = response.json()
    assert set(payload) == BRIEF_KEYS
    return payload


def test_scenario_brief_endpoint_and_404() -> None:
    response = client.get(f"/api/v1/scenarios/{LAMBDA_ID}/brief")
    assert response.status_code == 200
    brief = response.json()
    assert brief["title"] == get_scenario(LAMBDA_ID).name
    assert brief["filename"] == "blastradius-public-s3-over-privileged-lambda-brief.md"
    assert brief["mode"] == "analysis"
    assert brief["svg_source"] == "generated"
    assert "## Critical & high attack paths" in brief["markdown"]
    assert client.get("/api/v1/scenarios/unknown/brief").status_code == 404


def test_brief_for_scenario_with_client_svg_is_sanitized() -> None:
    svg = '<svg viewBox="0 0 4 4" onload="alert(1)"><script>x</script><g/></svg>'
    brief = _brief({"scenario_id": TF_ID, "svg_markup": svg})
    assert brief["svg_source"] == "client"
    assert "script" not in brief["svg_markup"]
    assert "onload" not in brief["svg_markup"]
    scenario = client.get(f"/api/v1/scenarios/{TF_ID}").json()
    assert brief["blast_radius_score"] == scenario["blast_radius_score"]


def test_brief_for_inline_payload() -> None:
    brief = _brief({"payload": _payload(LAMBDA_ID), "scenario_name": "my-plan"})
    assert brief["title"] == "my-plan"
    assert brief["filename"] == "blastradius-my-plan-brief.md"
    assert brief["markdown"].startswith("# PR Security & FinOps Brief: my-plan")


def test_brief_for_inline_pr_diff() -> None:
    sample = client.get("/api/v1/diff/sample").json()
    brief = _brief({key: sample[key] for key in DIFF_SAMPLE_KEYS})
    md = brief["markdown"]
    assert brief["mode"] == "diff"
    assert brief["title"] == f"PR Diff {sample['base_name']} vs {sample['head_name']}"
    assert "**Verdict: REGRESSED**" in md
    assert "## Newly introduced attack paths" in md
    assert "## Closed attack paths" in md
    assert "/ mo**)" in md
    assert "TOP NEWLY INTRODUCED ATTACK PATH" in brief["svg_markup"]


@pytest.mark.usefixtures("store")
def test_brief_for_snapshot_pr_diff() -> None:
    base = _create(LAMBDA_ID, "base")
    head = _create(TF_ID, "head")
    brief = _brief({"base_snapshot_id": base["id"], "head_snapshot_id": head["id"]})
    assert brief["mode"] == "diff"
    assert brief["title"] == "PR Diff base vs head"
    response = client.post(
        "/api/v1/brief",
        json={"base_snapshot_id": base["id"], "head_snapshot_id": "missing"},
    )
    assert response.status_code == 404


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"scenario_id": TF_ID, "payload": "x"},
        {"base_payload": "a"},
        {"payload": "definitely not infrastructure"},
        {"base_payload": "not iac", "head_payload": "still not iac"},
    ],
)
def test_brief_rejects_invalid_requests_with_400(body: dict[str, Any]) -> None:
    response = client.post("/api/v1/brief", json=body)
    assert response.status_code == 400
    assert response.json()["detail"]


def test_brief_unknown_scenario_is_404() -> None:
    response = client.post("/api/v1/brief", json={"scenario_id": "unknown"})
    assert response.status_code == 404


def test_brief_rejects_oversized_svg_with_422() -> None:
    body = {"scenario_id": TF_ID, "svg_markup": "x" * 2_000_001}
    assert client.post("/api/v1/brief", json=body).status_code == 422


def test_brief_markdown_attachment() -> None:
    response = client.post("/api/v1/brief/markdown", json={"scenario_id": TF_ID})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/markdown")
    filename = "blastradius-multi-az-rds-nat-gateway-cost-spike-brief.md"
    assert response.headers["content-disposition"] == (
        f'attachment; filename="{filename}"'
    )
    assert response.text.startswith("# PR Security & FinOps Brief: ")
    assert client.post("/api/v1/brief/markdown", json={}).status_code == 400
