"""OPA/Rego Conftest exporter: bundle layout, real conftest checks, API, CLI.

Integration tests shell out to a real ``conftest`` binary (``$CONFTEST_BIN``,
``PATH``, or ``~/.local/bin/conftest``) and are skipped only when it is absent.
"""

import json
import os
import shutil
import subprocess  # nosec B404 - runs a trusted local policy binary
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.cli import main
from app.engine.catalog import load_remediations
from app.engine.rego_exporter import (
    MODULES,
    analysis_flags,
    canonical_indent,
    conftest_command,
    export_for_analysis,
    export_rego_bundle,
    render_stdout,
    write_bundle,
)
from app.engine.scenarios import analyze_scenario
from app.main import app
from app.schemas import RegoBundle

ENGINE_FIXTURES = Path(__file__).resolve().parents[1] / "app" / "engine" / "fixtures"
REGO_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "rego"
LAMBDA_PLAN = ENGINE_FIXTURES / "public_s3_overprivileged_lambda.tfplan.json"
RDS_PLAN = ENGINE_FIXTURES / "multi_az_rds_nat_cost_spike.tfplan.json"
K8S_MANIFESTS = ENGINE_FIXTURES / "exposed_k8s_pod_cluster_admin.yaml"
RAG_PLAN = ENGINE_FIXTURES / "rag_vectordb_bedrock_vertex.tfplan.json"
OIDC_PLAN = ENGINE_FIXTURES / "unencrypted_tfstate_wildcard_oidc.tfplan.json"
GPU_MANIFESTS = ENGINE_FIXTURES / "k8s_gpu_inference_finops_spike.yaml"
HARDENED_PLAN = REGO_FIXTURES / "hardened.tfplan.json"
HARDENED_K8S = REGO_FIXTURES / "hardened_k8s.yaml"
LAMBDA_ID = "public-s3-overprivileged-lambda"
K8S_ID = "exposed-k8s-pod-cluster-admin"
RDS_ID = "multi-az-rds-nat-cost-spike"

client = TestClient(app)


def _find_binary(name: str, env_var: str) -> str | None:
    candidates = (
        os.environ.get(env_var),
        shutil.which(name),
        str(Path.home() / ".local" / "bin" / name),
    )
    for candidate in candidates:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


CONFTEST = _find_binary("conftest", "CONFTEST_BIN")
OPA = _find_binary("opa", "OPA_BIN")
needs_conftest = pytest.mark.skipif(CONFTEST is None, reason="conftest not installed")
needs_opa = pytest.mark.skipif(OPA is None, reason="opa not installed")


def _run(binary: str | None, *args: str) -> subprocess.CompletedProcess[str]:
    assert binary is not None
    return subprocess.run(  # noqa: S603 - fixed binary, test-controlled args
        [binary, *args], capture_output=True, text=True, check=False, timeout=120
    )


def _conftest_json(*args: str) -> list[dict[str, Any]]:
    proc = _run(CONFTEST, "test", "--no-color", "--output", "json", *args)
    assert proc.returncode in (0, 1), proc.stderr
    results = json.loads(proc.stdout)
    assert isinstance(results, list)
    return results


def _messages(results: list[dict[str, Any]], key: str) -> list[str]:
    return sorted(item["msg"] for result in results for item in result.get(key) or [])


@pytest.fixture(scope="module")
def bundle_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("rego-bundle")
    write_bundle(export_rego_bundle("all"), directory)
    return directory


def _evaluate(policy: Path, path: Path, package: str, combine: bool = False) -> Any:
    flags = ["--combine"] if combine else []
    scope = ["--policy", str(policy), "--namespace", package]
    return _conftest_json(*flags, *scope, str(path))


# --------------------------------------------------------------------------- #
# Bundle layout (pure Python)
# --------------------------------------------------------------------------- #


def test_full_bundle_has_one_module_per_evaluation_mode() -> None:
    bundle = export_rego_bundle()
    assert [f.filename for f in bundle.files] == [
        "terraform.rego",
        "kubernetes.rego",
        "kubernetes_combined.rego",
    ]
    assert bundle.catalog_version == load_remediations().version
    assert bundle.scenario_id is None
    exported = [rule_id for f in bundle.files for rule_id in f.rule_ids]
    assert sorted(exported) == sorted(load_remediations().rego_rules)


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("terraform", ["terraform.rego"]),
        ("kubernetes", ["kubernetes.rego", "kubernetes_combined.rego"]),
    ],
)
def test_target_filters_modules(target: Any, expected: list[str]) -> None:
    assert [f.filename for f in export_rego_bundle(target).files] == expected


def test_modules_are_complete_rego_v1() -> None:
    for policy in export_rego_bundle().files:
        assert f"\npackage {policy.package}\n\nimport rego.v1\n\n" in policy.content
        assert policy.content.endswith("}\n")
        assert "\n  " not in policy.content  # tabs only, like opa fmt
        assert f"# Rules: {', '.join(policy.rule_ids)}\n" in policy.content


def test_export_is_deterministic() -> None:
    assert export_rego_bundle() == export_rego_bundle()
    flags = ["public_bucket", "cluster_admin"]
    assert export_rego_bundle("all", flags) == export_rego_bundle("all", flags[::-1])


def test_conftest_command_mentions_combine_only_for_cross_document_rules() -> None:
    commands = {spec.filename: conftest_command(spec) for spec in MODULES}
    assert "--combine" in commands["kubernetes_combined.rego"]
    assert "--combine" not in commands["kubernetes.rego"]
    assert "--namespace blastradius.terraform plan.json" in commands["terraform.rego"]


def test_canonical_indent_converts_two_space_levels_to_tabs() -> None:
    assert canonical_indent("a {\n  b\n    c\n\n}") == "a {\n\tb\n\t\tc\n\n}"


def test_scenario_scoping_limits_rules_to_present_flags() -> None:
    result = analyze_scenario(LAMBDA_ID)
    bundle = export_for_analysis(result)
    assert bundle.scenario_id == LAMBDA_ID
    assert [f.filename for f in bundle.files] == ["terraform.rego"]
    expected = load_remediations().rule_ids_for(analysis_flags(result))
    assert bundle.files[0].rule_ids == expected
    assert "netpol" not in bundle.files[0].rule_ids


def test_kubernetes_scenario_exports_document_and_combined_modules() -> None:
    bundle = export_for_analysis(analyze_scenario(K8S_ID))
    names = [f.filename for f in bundle.files]
    assert names == ["kubernetes.rego", "kubernetes_combined.rego"]
    assert export_for_analysis(analyze_scenario(K8S_ID), "terraform").files == []


def test_write_bundle_and_stdout_rendering(tmp_path: Path) -> None:
    bundle = export_rego_bundle("kubernetes")
    written = write_bundle(bundle, tmp_path / "nested" / "policies")
    assert [p.name for p in written] == [f.filename for f in bundle.files]
    assert written[0].read_text(encoding="utf-8") == bundle.files[0].content
    rendered = render_stdout(bundle)
    assert rendered.startswith("# ---- kubernetes.rego ----\n")
    assert "# ---- kubernetes_combined.rego ----\n" in rendered


# --------------------------------------------------------------------------- #
# Real conftest verification
# --------------------------------------------------------------------------- #


@needs_conftest
def test_exported_bundle_is_opa_fmt_clean(bundle_dir: Path) -> None:
    proc = _run(CONFTEST, "fmt", "--check", str(bundle_dir))
    assert proc.returncode == 0, proc.stdout + proc.stderr


@needs_conftest
def test_conftest_verify_runs_rego_unit_tests(tmp_path: Path) -> None:
    write_bundle(export_rego_bundle(), tmp_path)
    for test_file in REGO_FIXTURES.glob("*_test.rego"):
        shutil.copy(test_file, tmp_path / test_file.name)
    proc = _run(CONFTEST, "verify", "--no-color", "--policy", str(tmp_path))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "17 tests, 17 passed" in proc.stdout


@needs_conftest
def test_lambda_plan_is_denied(bundle_dir: Path) -> None:
    results = _evaluate(bundle_dir, LAMBDA_PLAN, "blastradius.terraform")
    assert _messages(results, "failures") == [
        "aws_iam_role_policy.lambda_inline: IAM policy enables privilege escalation",
        "aws_iam_role_policy.lambda_inline: IAM policy grants wildcard actions",
        'aws_iam_role_policy.lambda_inline: IAM policy targets Resource "*"',
        "aws_lambda_function_url.api: Lambda Function URL must use AWS_IAM auth",
        "aws_s3_bucket.exports: S3 bucket lacks a full public access block",
    ]


@needs_conftest
def test_rds_nat_plan_is_denied(bundle_dir: Path) -> None:
    results = _evaluate(bundle_dir, RDS_PLAN, "blastradius.terraform")
    assert _messages(results, "failures") == [
        "aws_security_group.alb: ingress open to 0.0.0.0/0 on port 443",
        "aws_security_group.db: ingress open to 0.0.0.0/0 on port 5432",
    ]
    assert _messages(results, "warnings") == [
        "aws_lb.checkout: internet-facing load balancer without WAF"
    ]


@needs_conftest
def test_exposed_k8s_manifests_are_denied(bundle_dir: Path) -> None:
    results = _evaluate(bundle_dir, K8S_MANIFESTS, "blastradius.kubernetes")
    assert _messages(results, "failures") == [
        "Deployment/reporting-api: disable automountServiceAccountToken",
        "Deployment/reporting-api: pods must set runAsNonRoot",
        "Deployment/reporting-api: privileged container api",
        "reporting-api: Service exposed as LoadBalancer",
        "reporting-public: Ingress must terminate TLS",
        "reporting-sa-cluster-admin: "
        "binds cluster-admin to ServiceAccount reporting-sa",
    ]
    combined = _evaluate(
        bundle_dir, K8S_MANIFESTS, "blastradius.kubernetes.combined", combine=True
    )
    assert _messages(combined, "failures") == [
        "Deployment/reporting-api: no NetworkPolicy in namespace"
    ]


@needs_conftest
def test_rag_plan_is_denied_across_aws_and_gcp(bundle_dir: Path) -> None:
    results = _evaluate(bundle_dir, RAG_PLAN, "blastradius.terraform")
    failures = _messages(results, "failures")
    assert {
        "aws_apigatewayv2_route.query: API Gateway route must require an authorizer",
        "aws_iam_role_policy.rag_inline: IAM policy grants wildcard AI model access",
        "aws_opensearch_domain.vectors: vector store endpoint is not VPC-isolated",
        "aws_opensearch_domain.vectors: vector store must encrypt data at rest",
        "google_project_iam_member.corpus_admin: "
        "project-wide roles/storage.admin binding",
        "google_project_iam_member.vertex_admin: project-wide Vertex AI admin role",
        "google_service_account_iam_member.aws_federation: "
        "workload identity trusts a whole pool or account",
        "google_storage_bucket.rag_corpus: "
        "GCS bucket lacks a customer-managed encryption key",
        "google_vertex_ai_index_endpoint.rag: Vertex AI vector endpoint is public",
    } <= set(failures)


@needs_conftest
def test_oidc_plan_is_denied_but_protected_state_passes(bundle_dir: Path) -> None:
    results = _evaluate(bundle_dir, OIDC_PLAN, "blastradius.terraform")
    failures = _messages(results, "failures")
    assert failures == [
        "aws_iam_role.github_deploy: "
        "GitHub OIDC trust accepts wildcard subject repo:acme-corp/*",
        "aws_iam_role_policy.github_deploy: IAM policy enables privilege escalation",
        "aws_iam_role_policy.github_deploy: IAM policy grants wildcard actions",
        'aws_iam_role_policy.github_deploy: IAM policy targets Resource "*"',
        "aws_s3_bucket.tfstate: Terraform state bucket lacks SSE-KMS encryption",
        "aws_s3_bucket.tfstate: Terraform state bucket must enable versioning",
    ]
    assert not any("tfstate_staging" in message for message in failures)


@needs_conftest
def test_gpu_manifests_are_denied_and_warned(bundle_dir: Path) -> None:
    results = _evaluate(bundle_dir, GPU_MANIFESTS, "blastradius.kubernetes")
    assert _messages(results, "warnings") == [
        "Deployment/llm-inference: 6 fixed GPU replicas; "
        "add an HPA or KEDA ScaledObject"
    ]
    failures = _messages(results, "failures")
    assert "Deployment/llm-inference: privileged container vllm" in failures
    assert "ClusterRole/secret-reader: unscoped secrets access" in failures
    assert not any("embeddings-worker" in message for message in failures)


@needs_conftest
@pytest.mark.parametrize(
    ("path", "package", "combine"),
    [
        (HARDENED_PLAN, "blastradius.terraform", False),
        (HARDENED_K8S, "blastradius.kubernetes", False),
        (HARDENED_K8S, "blastradius.kubernetes.combined", True),
    ],
)
def test_hardened_inputs_pass(
    bundle_dir: Path, path: Path, package: str, combine: bool
) -> None:
    results = _evaluate(bundle_dir, path, package, combine)
    assert results
    assert _messages(results, "failures") == []
    assert _messages(results, "warnings") == []
    assert sum(result["successes"] for result in results) > 0


@needs_conftest
@pytest.mark.parametrize(
    ("scenario_id", "plan"),
    [
        (LAMBDA_ID, LAMBDA_PLAN),
        (RDS_ID, RDS_PLAN),
        ("rag-vectordb-bedrock-vertex", RAG_PLAN),
        ("unencrypted-tfstate-wildcard-oidc", OIDC_PLAN),
    ],
)
def test_scenario_scoped_bundle_still_denies_its_own_plan(
    tmp_path: Path, scenario_id: str, plan: Path
) -> None:
    write_bundle(export_for_analysis(analyze_scenario(scenario_id)), tmp_path)
    results = _evaluate(tmp_path, plan, "blastradius.terraform")
    assert _messages(results, "failures")


@needs_opa
def test_exported_bundle_passes_opa_check(bundle_dir: Path) -> None:
    proc = _run(OPA, "check", "--strict", str(bundle_dir))
    assert proc.returncode == 0, proc.stdout + proc.stderr


# --------------------------------------------------------------------------- #
# REST API
# --------------------------------------------------------------------------- #


def test_api_full_bundle() -> None:
    response = client.get("/api/v1/policies/rego")
    assert response.status_code == 200
    bundle = RegoBundle.model_validate(response.json())
    assert bundle == export_rego_bundle()


def test_api_target_and_scenario_scope() -> None:
    response = client.get(
        "/api/v1/policies/rego", params={"target": "kubernetes", "scenario_id": K8S_ID}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["scenario_id"] == K8S_ID
    assert [f["filename"] for f in body["files"]] == [
        "kubernetes.rego",
        "kubernetes_combined.rego",
    ]


def test_api_rejects_unknown_target_and_scenario() -> None:
    bad_target = client.get("/api/v1/policies/rego", params={"target": "cdk"})
    assert bad_target.status_code == 422
    unknown = client.get("/api/v1/policies/rego", params={"scenario_id": "nope"})
    assert unknown.status_code == 404


def test_api_module_as_plain_text() -> None:
    response = client.get("/api/v1/policies/rego/terraform.rego")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert response.text == export_rego_bundle("terraform").files[0].content


def test_api_module_outside_scope_and_bad_name() -> None:
    scoped = client.get(
        "/api/v1/policies/rego/terraform.rego", params={"scenario_id": K8S_ID}
    )
    assert scoped.status_code == 404
    assert "no rules" in scoped.json()["detail"]
    assert client.get("/api/v1/policies/rego/evil.rego").status_code == 422


def test_openapi_documents_policy_endpoints() -> None:
    paths = client.get("/openapi.json").json()["paths"]
    assert "/api/v1/policies/rego" in paths
    assert "/api/v1/catalog/metadata" in paths
    module = paths["/api/v1/policies/rego/{filename}"]["get"]["responses"]["200"]
    assert "text/plain" in module["content"]


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def test_cli_export_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["export-rego", "--target", "terraform"]) == 0
    out = capsys.readouterr().out
    assert out == render_stdout(export_rego_bundle("terraform"))


def test_cli_export_to_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["export-rego", "--output-dir", str(tmp_path / "policy")])
    assert code == 0
    out = capsys.readouterr().out
    assert out.count("wrote ") == 3
    assert sorted(p.name for p in (tmp_path / "policy").iterdir()) == [
        "kubernetes.rego",
        "kubernetes_combined.rego",
        "terraform.rego",
    ]


def test_cli_export_scoped_to_scenario(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["export-rego", "--scenario", K8S_ID]) == 0
    expected = export_for_analysis(analyze_scenario(K8S_ID))
    assert capsys.readouterr().out == render_stdout(expected)


def test_cli_export_scoped_to_input_file(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["export-rego", "--input", str(LAMBDA_PLAN)]) == 0
    out = capsys.readouterr().out
    assert "package blastradius.terraform\n" in out
    assert "blastradius.kubernetes" not in out


def test_cli_export_empty_scope_warns(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["export-rego", "--scenario", K8S_ID, "--target", "terraform"])
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out == ""
    assert "no policy rules match" in captured.err


def test_cli_export_unknown_scenario_is_usage_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["export-rego", "--scenario", "nope"]) == 2
    assert "unknown scenario: nope" in capsys.readouterr().err


def test_cli_export_scope_flags_are_mutually_exclusive() -> None:
    with pytest.raises(SystemExit) as info:
        main(["export-rego", "--scenario", K8S_ID, "--input", str(LAMBDA_PLAN)])
    assert info.value.code == 2


@needs_conftest
def test_cli_exported_directory_denies_fixture(tmp_path: Path) -> None:
    assert main(["export-rego", "--output-dir", str(tmp_path)]) == 0
    results = _evaluate(tmp_path, LAMBDA_PLAN, "blastradius.terraform")
    assert len(_messages(results, "failures")) == 5
