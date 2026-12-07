"""Deterministic SARIF 2.1.0 exporter."""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from app import __version__
from app.engine.diff import diff_analyses
from app.engine.gates import GATE_MAX_FINOPS_DELTA, GateOutcome
from app.engine.sarif import (
    FINGERPRINT_KEY,
    FINOPS_RULE_ID,
    SARIF_SCHEMA,
    TOOL_NAME,
    build_sarif_log,
    finops_result,
    normalize_artifact_uri,
    path_fingerprint,
    render_sarif_json,
)
from app.engine.scenarios import analyze_scenario
from app.schemas import AnalysisResult

TF_ID = "public-s3-overprivileged-lambda"
K8S_ID = "exposed-k8s-pod-cluster-admin"
COST_ID = "multi-az-rds-nat-cost-spike"
URI = "plans/stack.tfplan.json"
LEVELS = {"critical": "error", "high": "error", "medium": "warning"}


def _run(log: dict[str, Any]) -> dict[str, Any]:
    runs = log["runs"]
    assert isinstance(runs, list) and len(runs) == 1
    run: dict[str, Any] = runs[0]
    return run


def _attack_results(run: dict[str, Any]) -> list[dict[str, Any]]:
    return [r for r in run["results"] if r["ruleId"] != FINOPS_RULE_ID]


def _cheaper(result: AnalysisResult, delta: float) -> AnalysisResult:
    finops = result.finops.model_copy(
        update={"total_monthly_cost_usd": result.finops.total_monthly_cost_usd + delta}
    )
    return result.model_copy(update={"finops": finops})


def test_top_level_sarif_structure() -> None:
    result = analyze_scenario(TF_ID)
    log = build_sarif_log(result, URI)
    assert log["$schema"] == SARIF_SCHEMA
    assert log["version"] == "2.1.0"
    driver = _run(log)["tool"]["driver"]
    assert driver["name"] == TOOL_NAME
    assert driver["version"] == __version__
    assert len(_attack_results(_run(log))) == len(result.attack_paths) > 0


def test_every_result_rule_is_declared_sorted_and_indexed() -> None:
    for scenario in (TF_ID, K8S_ID, COST_ID):
        run = _run(build_sarif_log(analyze_scenario(scenario), URI))
        rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
        assert rule_ids == sorted(set(rule_ids))
        for res in run["results"]:
            assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        assert {res["ruleId"] for res in run["results"]} == set(rule_ids)


def test_severity_maps_to_sarif_level() -> None:
    result = analyze_scenario(TF_ID)
    run = _run(build_sarif_log(result, URI))
    for path, res in zip(result.attack_paths, run["results"], strict=True):
        assert res["level"] == LEVELS[path.severity]
        assert res["properties"]["severity"] == path.severity


def test_medium_path_maps_to_warning() -> None:
    result = analyze_scenario(TF_ID)
    medium = result.attack_paths[0].model_copy(update={"severity": "medium"})
    run = _run(
        build_sarif_log(result.model_copy(update={"attack_paths": [medium]}), URI)
    )
    assert run["results"][0]["level"] == "warning"
    assert run["results"][0]["ruleId"] == "BR-ATTACK-PATH-MEDIUM"


def test_result_message_locations_and_properties() -> None:
    result = analyze_scenario(TF_ID)
    path = result.attack_paths[0]
    res = _run(build_sarif_log(result, URI))["results"][0]
    hops = len(path.nodes) - 1
    assert path.id in res["message"]["text"]
    assert f"{hops} hop(s)" in res["message"]["text"]
    location = res["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == URI
    names = [loc["fullyQualifiedName"] for loc in location["logicalLocations"]]
    assert names == [path.nodes[0], path.nodes[-1]]
    props = res["properties"]
    assert props["path_id"] == path.id
    assert props["nodes"] == path.nodes
    impact = result.blast_impacts[path.nodes[0]]
    assert props["blast_radius_score"] == impact.blast_radius_score
    assert props["remediation_terraform"] == path.remediation_terraform
    assert props["remediation_opa_rego"] == path.remediation_opa_rego
    assert props["remediation_k8s"] == path.remediation_k8s
    assert "diff_state" not in props
    assert "baselineState" not in res


def test_score_falls_back_to_scenario_score_without_impact() -> None:
    result = analyze_scenario(TF_ID).model_copy(update={"blast_impacts": {}})
    res = _run(build_sarif_log(result, URI))["results"][0]
    assert res["properties"]["blast_radius_score"] == result.blast_radius_score


def test_code_flows_follow_ordered_hop_chain() -> None:
    result = analyze_scenario(K8S_ID)
    run = _run(build_sarif_log(result, URI))
    for path, res in zip(result.attack_paths, run["results"], strict=True):
        steps = res["codeFlows"][0]["threadFlows"][0]["locations"]
        assert [s["executionOrder"] for s in steps] == list(range(len(path.nodes)))
        hop_ids = [
            s["location"]["logicalLocations"][0]["fullyQualifiedName"] for s in steps
        ]
        assert hop_ids == path.nodes


def test_fingerprints_are_stable_and_position_independent() -> None:
    result = analyze_scenario(TF_ID)
    path = result.attack_paths[0]
    expected = hashlib.sha256(
        json.dumps(path.nodes, separators=(",", ":")).encode()
    ).hexdigest()
    assert path_fingerprint(path) == expected
    renamed = path.model_copy(update={"id": "AP-99", "title": "renamed"})
    assert path_fingerprint(renamed) == expected
    fingerprints = [path_fingerprint(p) for p in result.attack_paths]
    assert len(set(fingerprints)) == len(fingerprints)
    res = _run(build_sarif_log(result, URI))["results"][0]
    assert res["partialFingerprints"] == {FINGERPRINT_KEY: expected}


def test_render_is_byte_identical_across_runs() -> None:
    first = render_sarif_json(analyze_scenario(TF_ID), URI)
    second = render_sarif_json(analyze_scenario(TF_ID), URI)
    assert first == second
    assert first.endswith("\n")
    assert json.loads(first)["version"] == "2.1.0"


def test_diff_state_marks_new_and_persisting_paths() -> None:
    head = analyze_scenario(TF_ID)
    base = head.model_copy(update={"attack_paths": head.attack_paths[1:]})
    diff = diff_analyses(base, head)
    run = _run(build_sarif_log(head, URI, diff))
    states = [r["properties"]["diff_state"] for r in _attack_results(run)]
    assert states[0] == "new"
    assert set(states[1:]) == {"persisting"}
    baseline = [r["baselineState"] for r in _attack_results(run)]
    assert baseline[0] == "new"
    assert set(baseline[1:]) == {"unchanged"}
    assert run["properties"]["diff"]["new_attack_paths"] == 1


def test_finops_result_emitted_for_cost_increase() -> None:
    base = analyze_scenario(COST_ID)
    head = _cheaper(base, 250.0)
    run = _run(build_sarif_log(head, URI, diff_analyses(base, head)))
    finops = [r for r in run["results"] if r["ruleId"] == FINOPS_RULE_ID]
    assert len(finops) == 1
    assert finops[0]["level"] == "warning"
    assert finops[0]["properties"]["finops_delta_usd"] == pytest.approx(250.0)
    assert FINOPS_RULE_ID in [r["id"] for r in run["tool"]["driver"]["rules"]]


def test_finops_result_is_error_when_gate_fails() -> None:
    base = analyze_scenario(COST_ID)
    head = _cheaper(base, -10.0)
    diff = diff_analyses(base, head)
    gate = GateOutcome(GATE_MAX_FINOPS_DELTA, False, "delta too high")
    res = finops_result(diff, URI, [gate])
    assert res is not None
    assert res["level"] == "error"
    assert res["properties"]["gate_failed"] is True


def test_no_finops_result_without_diff_or_cost_increase() -> None:
    base = analyze_scenario(COST_ID)
    assert finops_result(None, URI, []) is None
    diff = diff_analyses(base, _cheaper(base, -5.0))
    passing = GateOutcome(GATE_MAX_FINOPS_DELTA, True, "ok")
    assert finops_result(diff, URI, [passing]) is None


def test_invocation_captures_gate_outcomes() -> None:
    gates = [
        GateOutcome("max-blast-score", True, "ok"),
        GateOutcome("fail-on-critical-path", False, "critical"),
    ]
    run = _run(build_sarif_log(analyze_scenario(TF_ID), URI, gates=gates))
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is True
    assert invocation["exitCode"] == 1
    assert invocation["properties"]["gates_passed"] is False
    assert [g["gate"] for g in invocation["properties"]["gates"]] == [
        "max-blast-score",
        "fail-on-critical-path",
    ]
    clean = _run(build_sarif_log(analyze_scenario(TF_ID), URI))
    assert clean["invocations"][0]["exitCode"] == 0


def test_empty_analysis_has_no_rules_or_results() -> None:
    result = analyze_scenario(TF_ID).model_copy(update={"attack_paths": []})
    run = _run(build_sarif_log(result, URI, tool_version="9.9.9"))
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run["tool"]["driver"]["version"] == "9.9.9"


def test_normalize_artifact_uri_variants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inside = tmp_path / "repo"
    (inside / "infra").mkdir(parents=True)
    monkeypatch.chdir(inside)
    assert normalize_artifact_uri("infra/main.tf") == "infra/main.tf"
    assert normalize_artifact_uri(str(inside / "infra" / "main.tf")) == "infra/main.tf"
    outside = tmp_path / "elsewhere.tf"
    assert normalize_artifact_uri(str(outside)) == outside.resolve().as_uri()
    remote = "https://example.invalid/plan.json"
    assert normalize_artifact_uri(remote) == remote
