"""Zero-server deterministic ``blast-radius check`` CLI."""

import json
import runpy
import sys
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any

import pytest

from app import __version__, cli
from app.cli import EXIT_GATE_FAILED, EXIT_OK, EXIT_USAGE, main
from app.config import Settings
from app.engine.analyzer import analyze_payload
from app.engine.gates import GateConfigError, GateThresholds, evaluate_gates
from app.engine.sarif import FINOPS_RULE_ID

ENGINE_FIXTURES = Path(__file__).resolve().parents[1] / "app" / "engine" / "fixtures"
TEST_FIXTURES = Path(__file__).resolve().parent / "fixtures"
TF_JSON = str(ENGINE_FIXTURES / "public_s3_overprivileged_lambda.tfplan.json")
COST_JSON = str(ENGINE_FIXTURES / "multi_az_rds_nat_cost_spike.tfplan.json")
K8S_YAML = str(ENGINE_FIXTURES / "exposed_k8s_pod_cluster_admin.yaml")
HCL_TF = str(TEST_FIXTURES / "irsa_stack.tf")
IRSA_YAML = str(TEST_FIXTURES / "irsa_stack.yaml")
EXTRA_TF = """\
resource "aws_s3_bucket" "audit_logs" {
  bucket = "audit-logs"
}

resource "aws_s3_bucket_public_access_block" "audit_logs" {
  bucket                  = aws_s3_bucket.audit_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
"""

CliRun = tuple[int, str, str]


def _check(capsys: pytest.CaptureFixture[str], *argv: str) -> CliRun:
    code = main(["check", *argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _json(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, Any]:
    code, out, _ = _check(capsys, *argv, "--output", "json")
    return code, json.loads(out)


# --------------------------------------------------------------------------- #
# Inputs & formats
# --------------------------------------------------------------------------- #


def test_terraform_json_text_output(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = _check(capsys, TF_JSON)
    assert code == EXIT_OK
    assert err == ""
    assert "BlastRadius-IaC check: public_s3_overprivileged_lambda.tfplan" in out
    assert "(terraform_json)" in out
    assert "result: PASSED" in out
    assert "[critical] AP-01" in out or "[high] AP-01" in out


def test_json_output_is_deterministic(capsys: pytest.CaptureFixture[str]) -> None:
    _, first = _check(capsys, TF_JSON, "--output", "json")[:2]
    _, second = _check(capsys, TF_JSON, "--output", "json")[:2]
    assert first == second
    document = json.loads(first)
    assert document["passed"] is True
    assert document["gates"] == []
    assert document["diff"] is None
    assert document["snapshot"] is None
    assert document["analysis"]["source_format"] == "terraform_json"


def test_hcl_file_and_explicit_format(capsys: pytest.CaptureFixture[str]) -> None:
    code, document = _json(capsys, HCL_TF, "--format", "terraform_hcl", "--name", "x")
    assert code == EXIT_OK
    assert document["analysis"]["source_format"] == "terraform_hcl"
    assert document["analysis"]["scenario_name"] == "x"


def test_directory_of_tf_files_is_concatenated_in_sorted_order(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    stack = tmp_path / "stack"
    stack.mkdir()
    (stack / "b_main.tf").write_text(Path(HCL_TF).read_text(encoding="utf-8"))
    (stack / "a_extra.tf").write_text(EXTRA_TF)
    (stack / "notes.md").write_text("ignored")
    code, document = _json(capsys, str(stack))
    _, single = _json(capsys, HCL_TF)
    assert code == EXIT_OK
    analysis = document["analysis"]
    assert analysis["scenario_name"] == "stack"
    assert analysis["source_format"] == "terraform_hcl"
    assert len(analysis["nodes"]) == len(single["analysis"]["nodes"]) + 2
    assert any("audit_logs" in node["id"] for node in analysis["nodes"])


def test_kubernetes_yaml(capsys: pytest.CaptureFixture[str]) -> None:
    code, document = _json(capsys, K8S_YAML)
    assert code == EXIT_OK
    assert document["analysis"]["source_format"] == "kubernetes_yaml"
    assert document["analysis"]["attack_paths"]


def test_hybrid_envelope_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    envelope = tmp_path / "hybrid.json"
    envelope.write_text(
        json.dumps(
            {
                "terraform": Path(HCL_TF).read_text(encoding="utf-8"),
                "kubernetes": Path(IRSA_YAML).read_text(encoding="utf-8"),
            }
        )
    )
    code, document = _json(capsys, str(envelope))
    assert code == EXIT_OK
    assert document["analysis"]["source_format"] == "hybrid"


def test_hybrid_k8s_flag_links_layers(capsys: pytest.CaptureFixture[str]) -> None:
    code, document = _json(capsys, HCL_TF, "--k8s", IRSA_YAML)
    assert code == EXIT_OK
    analysis = document["analysis"]
    assert analysis["source_format"] == "hybrid"
    assert any(edge["label"] == "IRSA assumes IAM role" for edge in analysis["edges"])


# --------------------------------------------------------------------------- #
# Diff & gates
# --------------------------------------------------------------------------- #


def test_base_diff_unchanged_with_hybrid_layers(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out, _ = _check(
        capsys, HCL_TF, "--k8s", IRSA_YAML, "--base", HCL_TF, "--base-k8s", IRSA_YAML
    )
    assert code == EXIT_OK
    assert "diff vs base       : unchanged (blast +0, finops +0.00 USD" in out


def test_base_diff_reports_regression(capsys: pytest.CaptureFixture[str]) -> None:
    code, document = _json(capsys, TF_JSON, "--base", K8S_YAML)
    assert code == EXIT_OK
    assert document["diff"]["status"] in {"regressed", "improved"}
    assert document["diff"]["new_attack_paths"]


def test_max_blast_score_pass_and_fail(capsys: pytest.CaptureFixture[str]) -> None:
    _, document = _json(capsys, TF_JSON)
    score = document["analysis"]["blast_radius_score"]
    assert score > 0
    code, out, _ = _check(capsys, TF_JSON, "--max-blast-score", str(score))
    assert code == EXIT_OK
    assert f"gate PASS max-blast-score: blast radius score {score} <= {score}" in out
    code, out, _ = _check(capsys, TF_JSON, "--max-blast-score", str(score - 1))
    assert code == EXIT_GATE_FAILED
    assert "gate FAIL max-blast-score" in out
    assert "result: FAILED" in out


def test_fail_on_critical_path(capsys: pytest.CaptureFixture[str]) -> None:
    code, document = _json(capsys, K8S_YAML, "--fail-on-critical-path")
    severities = {p["severity"] for p in document["analysis"]["attack_paths"]}
    assert "critical" in severities
    assert code == EXIT_GATE_FAILED
    assert document["passed"] is False
    assert document["gates"][0]["gate"] == "fail-on-critical-path"


def test_fail_on_critical_path_passes_without_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clean = tmp_path / "clean.tf"
    clean.write_text(EXTRA_TF)
    code, out, _ = _check(capsys, str(clean), "--fail-on-critical-path")
    assert code == EXIT_OK
    assert "gate PASS fail-on-critical-path: no critical attack paths" in out


def test_max_finops_delta_pass_and_fail(capsys: pytest.CaptureFixture[str]) -> None:
    _, document = _json(capsys, COST_JSON, "--base", TF_JSON)
    delta = document["diff"]["finops_delta_usd"]
    assert delta > 0
    code, _, _ = _check(
        capsys, COST_JSON, "--base", TF_JSON, "--max-finops-delta", str(delta)
    )
    assert code == EXIT_OK
    code, out, _ = _check(
        capsys, COST_JSON, "--base", TF_JSON, "--max-finops-delta", "0"
    )
    assert code == EXIT_GATE_FAILED
    assert "gate FAIL max-finops-delta" in out


def test_combined_gates_report_every_reason(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, document = _json(
        capsys,
        COST_JSON,
        "--base",
        TF_JSON,
        "--max-blast-score",
        "0",
        "--fail-on-critical-path",
        "--max-finops-delta",
        "1000000",
    )
    assert code == EXIT_GATE_FAILED
    gates = [g["gate"] for g in document["gates"]]
    assert gates == ["max-blast-score", "fail-on-critical-path", "max-finops-delta"]
    assert document["gates"][2]["passed"] is True


# --------------------------------------------------------------------------- #
# SARIF & snapshots
# --------------------------------------------------------------------------- #


def test_sarif_file_output_creates_parent_dirs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "reports" / "nested" / "blast.sarif"
    code, out, _ = _check(
        capsys,
        COST_JSON,
        "--base",
        TF_JSON,
        "--max-finops-delta",
        "0",
        "--sarif",
        str(report),
    )
    assert code == EXIT_GATE_FAILED
    assert "result: FAILED" in out
    log = json.loads(report.read_text(encoding="utf-8"))
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    assert run["invocations"][0]["exitCode"] == EXIT_GATE_FAILED
    finops = [r for r in run["results"] if r["ruleId"] == FINOPS_RULE_ID]
    assert finops[0]["level"] == "error"
    assert {"new", "persisting"} >= {
        r["properties"]["diff_state"]
        for r in run["results"]
        if "diff_state" in r["properties"]
    }


def test_sarif_to_stdout_via_dash(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _check(capsys, TF_JSON, "--output", "json", "--sarif", "-")
    assert code == EXIT_OK
    decoder = json.JSONDecoder()
    report, end = decoder.raw_decode(out)
    sarif, _ = decoder.raw_decode(out[end:].lstrip())
    assert "analysis" in report
    assert sarif["version"] == "2.1.0"


def test_output_sarif(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(ENGINE_FIXTURES.parents[2])
    code, out, _ = _check(capsys, TF_JSON, "--output", "sarif")
    assert code == EXIT_OK
    log = json.loads(out)
    uri = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert uri == "app/engine/fixtures/public_s3_overprivileged_lambda.tfplan.json"


def test_save_snapshot_is_idempotent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "db" / "snapshots.db"
    code, out, _ = _check(capsys, TF_JSON, "--save-snapshot", "--db-path", str(db))
    assert code == EXIT_OK
    assert "(created)" in out
    _, document = _json(capsys, TF_JSON, "--save-snapshot", "--db-path", str(db))
    assert document["snapshot"]["created"] is False
    assert document["snapshot"]["id"].startswith("snap-")


def test_save_snapshot_hybrid_uses_settings_db(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = tmp_path / "settings.db"
    monkeypatch.setattr(cli, "get_settings", lambda: Settings(db_path=str(db)))
    code, out, _ = _check(capsys, HCL_TF, "--k8s", IRSA_YAML, "--save-snapshot")
    assert code == EXIT_OK
    assert "(created)" in out
    assert db.exists()


# --------------------------------------------------------------------------- #
# Errors (exit 2)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["missing.tf"], "input not found: missing.tf"),
        ([TF_JSON, "--max-finops-delta", "10"], "--max-finops-delta requires --base"),
        ([TF_JSON, "--base-k8s", IRSA_YAML], "--base-k8s requires --base"),
        (
            [HCL_TF, "--k8s", IRSA_YAML, "--format", "kubernetes_yaml"],
            "--format kubernetes_yaml cannot be combined",
        ),
        (
            [
                TF_JSON,
                "--base",
                HCL_TF,
                "--base-k8s",
                IRSA_YAML,
                "--base-format",
                "hybrid",
            ],
            "--base-format hybrid cannot be combined",
        ),
        ([TF_JSON, "--base", "missing-base.json"], "input not found"),
    ],
)
def test_usage_errors_exit_2(
    capsys: pytest.CaptureFixture[str], argv: list[str], message: str
) -> None:
    code, out, err = _check(capsys, *argv)
    assert code == EXIT_USAGE
    assert out == ""
    assert err.startswith("blast-radius: error: ")
    assert message in err


def test_invalid_payload_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    code, _, err = _check(capsys, str(broken))
    assert code == EXIT_USAGE
    assert "invalid JSON payload" in err


def test_empty_directory_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = _check(capsys, str(tmp_path))
    assert code == EXIT_USAGE
    assert "no .tf files found" in err


def test_unusable_db_path_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = _check(
        capsys, TF_JSON, "--save-snapshot", "--db-path", str(tmp_path)
    )
    assert code == EXIT_USAGE
    assert err.startswith("blast-radius: error: ")


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["check"],
        ["check", TF_JSON, "--max-blast-score", "101"],
        ["check", TF_JSON, "--max-blast-score", "high"],
        ["check", TF_JSON, "--max-finops-delta", "nan"],
        ["check", TF_JSON, "--max-finops-delta", "lots"],
        ["check", TF_JSON, "--format", "cdk"],
    ],
)
def test_argparse_errors_exit_2(
    capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    assert excinfo.value.code == EXIT_USAGE
    assert "usage: blast-radius" in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# Entrypoints
# --------------------------------------------------------------------------- #


def test_python_dash_m_entrypoint(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", ["blast-radius", "check", TF_JSON])
    monkeypatch.delitem(sys.modules, "app.cli", raising=False)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("app.cli", run_name="__main__")
    assert excinfo.value.code == EXIT_OK
    assert "result: PASSED" in capsys.readouterr().out


def test_help_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["check", "--help"])
    assert excinfo.value.code == EXIT_OK
    assert "--max-blast-score" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["--version"])
    assert capsys.readouterr().out.strip() == __version__


def test_finops_gate_without_diff_is_a_config_error() -> None:
    result = analyze_payload(Path(TF_JSON).read_text(encoding="utf-8"))
    with pytest.raises(GateConfigError, match="requires a --base"):
        evaluate_gates(result, None, GateThresholds(max_finops_delta=1.0))


def test_console_script_is_registered() -> None:
    scripts = entry_points(group="console_scripts", name="blast-radius")
    assert [script.value for script in scripts] == ["app.cli:main"]


# --------------------------------------------------------------------------- #
# --brief (PR Security & FinOps Markdown brief)
# --------------------------------------------------------------------------- #


def test_brief_file_for_single_analysis(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    destination = tmp_path / "reports" / "brief.md"
    code, out, _ = _check(capsys, K8S_YAML, "--brief", str(destination))
    assert code == EXIT_OK
    assert "result: PASSED" in out
    markdown = destination.read_text(encoding="utf-8")
    assert markdown.startswith(
        "# PR Security & FinOps Brief: exposed_k8s_pod_cluster_admin"
    )
    assert "Single-plan analysis." in markdown
    assert "## Visual summary" in markdown


def test_brief_file_for_pr_diff_alongside_sarif(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    brief = tmp_path / "brief.md"
    sarif = tmp_path / "out.sarif"
    code, _, _ = _check(
        capsys,
        COST_JSON,
        "--base",
        TF_JSON,
        "--brief",
        str(brief),
        "--sarif",
        str(sarif),
    )
    assert code == EXIT_OK
    markdown = brief.read_text(encoding="utf-8")
    assert "Before/After pull-request diff (head vs base)." in markdown
    assert "| Signal | Base | Head | Delta |" in markdown
    assert "## Closed attack paths" in markdown
    assert json.loads(sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_brief_to_stdout_via_dash(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _check(capsys, TF_JSON, "--output", "json", "--brief", "-")
    assert code == EXIT_OK
    document, brief = out.split("\n# PR Security & FinOps Brief: ", 1)
    assert json.loads(document)["passed"] is True
    assert brief.startswith("public_s3_overprivileged_lambda")
