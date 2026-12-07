"""Tests for cross-layer Kubernetes workload identity -> cloud IAM linking."""

import json
from pathlib import Path
from typing import Any

import pytest

from app.engine.analyzer import analyze_payload, detect_format
from app.engine.graph import node_flags
from app.engine.hybrid import (
    AZURE_LABEL,
    GCP_LABEL,
    IRSA_LABEL,
    HybridPayloadError,
    analyze_hybrid,
    identity_links,
    link_hybrid_layers,
    parse_hybrid,
    parse_hybrid_payload,
    resolve_terraform_format,
)
from app.engine.k8s_parser import k8s_id, parse_kubernetes_yaml, role_name_from_arn
from app.engine.terraform_parser import (
    TerraformPlanError,
    irsa_trust_subjects,
    parse_terraform_json,
)
from app.schemas import AnalysisResult, GraphEdge, GraphNode

FIXTURES = Path(__file__).parent / "fixtures"
TF_HCL = (FIXTURES / "irsa_stack.tf").read_text(encoding="utf-8")
K8S_YAML = (FIXTURES / "irsa_stack.yaml").read_text(encoding="utf-8")

ORDERS_SA = k8s_id("ServiceAccount", "prod", "orders-api")
BATCH_SA = k8s_id("ServiceAccount", "batch", "nightly")
STAGING_SA = k8s_id("ServiceAccount", "staging", "nightly")
REPORTING_SA = k8s_id("ServiceAccount", "analytics", "reporting")
BILLING_SA = k8s_id("ServiceAccount", "billing", "billing")
INGRESS = k8s_id("Ingress", "prod", "orders-public")
SERVICE = k8s_id("Service", "prod", "orders-api")
DEPLOY = k8s_id("Deployment", "prod", "orders-api")
ORDERS_ROLE = "aws_iam_role.orders_irsa"
BATCH_ROLE = "aws_iam_role.batch"

Edges = dict[tuple[str, str], GraphEdge]


def _service_account(name: str, namespace: str, annotations: dict[str, str]) -> str:
    return json.dumps(
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "annotations": annotations,
            },
        }
    )


def _plan(*resources: tuple[str, dict[str, Any]]) -> str:
    entries = [
        {
            "address": address,
            "mode": "managed",
            "type": address.split(".")[0],
            "name": address.split(".")[1],
            "values": values,
        }
        for address, values in resources
    ]
    return json.dumps({"planned_values": {"root_module": {"resources": entries}}})


def _trust(*subjects: str, operator: str = "StringEquals") -> str:
    return json.dumps(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Condition": {operator: {"oidc.eks/id/X:sub": list(subjects)}},
                }
            ]
        }
    )


def _edges(nodes_edges: tuple[list[GraphNode], list[GraphEdge]]) -> Edges:
    return {(edge.source, edge.target): edge for edge in nodes_edges[1]}


@pytest.fixture(scope="module")
def stack() -> AnalysisResult:
    return analyze_hybrid(TF_HCL, K8S_YAML)


# --------------------------------------------------------------------------- #
# Parser hooks
# --------------------------------------------------------------------------- #


def test_k8s_service_account_records_workload_identity_annotations() -> None:
    nodes, _ = parse_kubernetes_yaml(K8S_YAML)
    by_id = {node.id: node for node in nodes}
    orders = by_id[ORDERS_SA].metadata
    assert orders["irsa_role_arn"] == (
        "arn:aws:iam::123456789012:role/platform/orders-irsa"
    )
    assert orders["irsa_role_name"] == "orders-irsa"
    assert by_id[REPORTING_SA].metadata["gcp_service_account"] == (
        "reporting@acme-analytics.iam.gserviceaccount.com"
    )
    assert by_id[BILLING_SA].metadata["azure_client_id"] == "billing-identity"
    assert "irsa_role_arn" not in by_id[BATCH_SA].metadata


@pytest.mark.parametrize(
    ("arn", "name"),
    [
        ("arn:aws:iam::1:role/app", "app"),
        ("arn:aws:iam::1:role/a/b/c/app", "app"),
        ("arn:aws:iam::1:user/app", ""),
        ("", ""),
    ],
)
def test_role_name_from_arn(arn: str, name: str) -> None:
    assert role_name_from_arn(arn) == name


def test_irsa_trust_subjects_filters_statements() -> None:
    policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["sts:AssumeRoleWithWebIdentity"],
                "Condition": {
                    "StringLike": {
                        "x:sub": ["system:serviceaccount:a:*", "repo:org/*"],
                        "x:aud": "sts.amazonaws.com",
                    },
                    "StringEquals": {"y:sub": "system:serviceaccount:b:c"},
                },
            },
            {
                "Effect": "Deny",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {"StringEquals": {"x:sub": "system:serviceaccount:d:e"}},
            },
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"x:sub": "system:serviceaccount:f:g"}},
            },
        ]
    }
    assert irsa_trust_subjects(json.dumps(policy)) == [
        "system:serviceaccount:a:*",
        "system:serviceaccount:b:c",
    ]
    assert irsa_trust_subjects("{not json") == []
    assert irsa_trust_subjects(None) == []


def test_terraform_identity_metadata_without_score_changes() -> None:
    plan = _plan(
        ("aws_iam_role.r", {"name": "r", "arn": "arn:aws:iam::1:role/r"}),
        ("aws_iam_role.plain", {"name": "plain"}),
        ("google_service_account.g", {"account_id": "g", "project": "p"}),
        ("google_service_account.e", {"account_id": "e", "email": "e@x.io"}),
        ("azurerm_user_assigned_identity.a", {"name": "a", "client_id": "cid"}),
    )
    nodes = {node.id: node for node in parse_terraform_json(plan)[0]}
    assert nodes["aws_iam_role.r"].metadata["arn"] == "arn:aws:iam::1:role/r"
    assert nodes["aws_iam_role.r"].risk_score == nodes["aws_iam_role.plain"].risk_score
    assert "irsa_subjects" not in nodes["aws_iam_role.plain"].metadata
    gcp = nodes["google_service_account.g"]
    assert gcp.category == "iam"
    assert gcp.provider == "generic"
    assert gcp.metadata["gcp_email"] == "g@p.iam.gserviceaccount.com"
    assert nodes["google_service_account.e"].metadata["gcp_email"] == "e@x.io"
    azure = nodes["azurerm_user_assigned_identity.a"]
    assert azure.category == "iam"
    assert azure.metadata["azure_client_id"] == "cid"


# --------------------------------------------------------------------------- #
# Linking
# --------------------------------------------------------------------------- #


def test_fixture_stack_links_every_identity_kind(stack: AnalysisResult) -> None:
    links = {(e.source, e.target): e.label for e in stack.edges if e.label != "grants"}
    assert links[(ORDERS_SA, ORDERS_ROLE)] == IRSA_LABEL
    assert links[(BATCH_SA, BATCH_ROLE)] == IRSA_LABEL
    assert links[(REPORTING_SA, "google_service_account.reporting")] == GCP_LABEL
    assert links[(BILLING_SA, "azurerm_user_assigned_identity.billing")] == (
        AZURE_LABEL
    )
    assert (STAGING_SA, BATCH_ROLE) not in links
    assert (ORDERS_SA, BATCH_ROLE) not in links
    edge = next(
        e for e in stack.edges if (e.source, e.target) == (BATCH_SA, BATCH_ROLE)
    )
    assert edge.relation == "assumes"
    assert edge.is_attack_vector


def test_pivot_nodes_are_marked(stack: AnalysisResult) -> None:
    nodes = {node.id: node for node in stack.nodes}
    for node_id in (ORDERS_SA, ORDERS_ROLE, BATCH_SA, BATCH_ROLE, BILLING_SA):
        assert nodes[node_id].metadata["identity_pivot"] is True
    assert "identity_pivot" not in nodes[STAGING_SA].metadata
    assert "identity_pivot" not in nodes["aws_s3_bucket.exports"].metadata


def test_full_cross_layer_attack_path(stack: AnalysisResult) -> None:
    assert stack.source_format == "hybrid"
    assert stack.scenario_name == "hybrid-stack"
    expected_prefix = [
        INGRESS,
        SERVICE,
        DEPLOY,
        ORDERS_SA,
        ORDERS_ROLE,
        "aws_iam_role_policy.orders",
    ]
    targets = {
        path.nodes[-1]
        for path in stack.attack_paths
        if path.nodes[: len(expected_prefix)] == expected_prefix
    }
    assert {"aws_s3_bucket.exports", "aws_secretsmanager_secret.db"} <= targets
    path = next(p for p in stack.attack_paths if p.nodes[-1] == "aws_s3_bucket.exports")
    assert "ServiceAccount/orders-api -[assumes]-> aws_iam_role.orders_irsa" in (
        path.summary
    )
    assert f"{ORDERS_SA}->{ORDERS_ROLE}" in path.edges
    impact = stack.blast_impacts[INGRESS]
    assert "aws_s3_bucket.exports" in impact.critical_assets_reached


def test_rds_reached_through_wildcard_trust_role() -> None:
    k8s = K8S_YAML + "\n---\n" + _public_batch_workload()
    result = analyze_hybrid(TF_HCL, k8s, "batch")
    paths = [p.nodes for p in result.attack_paths]
    assert any(
        nodes[-3:]
        == [BATCH_ROLE, "aws_iam_role_policy.batch", "aws_db_instance.orders"]
        and BATCH_SA in nodes
        for nodes in paths
    )


def _public_batch_workload() -> str:
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "runner", "namespace": "batch"},
        "spec": {
            "serviceAccountName": "nightly",
            "containers": [
                {"name": "r", "image": "x", "securityContext": {"privileged": True}}
            ],
        },
    }
    return json.dumps(pod)


def test_irsa_exact_arn_match_from_json_plan() -> None:
    arn = "arn:aws:iam::123456789012:role/custom-path/unrelated-name"
    plan = _plan(
        ("aws_iam_role.exact", {"name": "something-else", "arn": arn}),
        ("aws_iam_role.decoy", {"name": "other"}),
    )
    k8s = _service_account("app", "prod", {"eks.amazonaws.com/role-arn": arn})
    edges = _edges(parse_hybrid(plan, k8s))
    assert edges[(k8s_id("ServiceAccount", "prod", "app"), "aws_iam_role.exact")]
    assert len([e for e in edges.values() if e.label == IRSA_LABEL]) == 1


def test_trust_wildcards_match_namespace_and_name_patterns() -> None:
    plan = _plan(
        (
            "aws_iam_role.ns",
            {
                "name": "ns",
                "assume_role_policy": _trust(
                    "system:serviceaccount:team-a:*", operator="StringLike"
                ),
            },
        ),
        (
            "aws_iam_role.prefix",
            {
                "name": "prefix",
                "assume_role_policy": _trust(
                    "system:serviceaccount:*:worker-?", operator="StringLike"
                ),
            },
        ),
    )
    k8s = "\n---\n".join(
        [
            _service_account("api", "team-a", {}),
            _service_account("worker-1", "team-b", {}),
            _service_account("worker-10", "team-c", {}),
        ]
    )
    links = {(e.source, e.target) for e in parse_hybrid(plan, k8s)[1]}
    assert (k8s_id("ServiceAccount", "team-a", "api"), "aws_iam_role.ns") in links
    worker = k8s_id("ServiceAccount", "team-b", "worker-1")
    assert (worker, "aws_iam_role.prefix") in links
    assert (worker, "aws_iam_role.ns") not in links
    too_long = k8s_id("ServiceAccount", "team-c", "worker-10")
    assert (too_long, "aws_iam_role.prefix") not in links


@pytest.mark.parametrize(
    ("values", "linked"),
    [
        ({"account_id": "rep", "project": "proj"}, True),
        ({"account_id": "rep"}, True),
        ({"email": "rep@proj.iam.gserviceaccount.com"}, True),
        ({"account_id": "rep", "project": "other"}, False),
        ({"account_id": "nope", "project": "proj"}, False),
    ],
)
def test_gcp_workload_identity_matching(values: dict[str, str], linked: bool) -> None:
    plan = _plan(("google_service_account.g", values))
    email = "rep@proj.iam.gserviceaccount.com"
    k8s = _service_account("rep", "ns", {"iam.gke.io/gcp-service-account": email})
    links = {(e.source, e.target) for e in parse_hybrid(plan, k8s)[1]}
    sa = k8s_id("ServiceAccount", "ns", "rep")
    assert ((sa, "google_service_account.g") in links) is linked


@pytest.mark.parametrize(
    ("annotation", "linked"),
    [("0000-1111", True), ("billing", True), ("ffff-9999", False)],
)
def test_azure_workload_identity_matching(annotation: str, linked: bool) -> None:
    plan = _plan(
        (
            "azurerm_user_assigned_identity.mi",
            {"name": "billing", "client_id": "0000-1111"},
        )
    )
    k8s = _service_account(
        "billing", "ns", {"azure.workload.identity/client-id": annotation}
    )
    links = {(e.source, e.target) for e in parse_hybrid(plan, k8s)[1]}
    sa = k8s_id("ServiceAccount", "ns", "billing")
    assert ((sa, "azurerm_user_assigned_identity.mi") in links) is linked


def test_link_without_matches_merges_layers_untouched() -> None:
    tf_nodes, tf_edges = parse_terraform_json(
        _plan(("aws_s3_bucket.b", {"bucket": "b"}))
    )
    k8s_nodes, k8s_edges = parse_kubernetes_yaml(_service_account("a", "ns", {}))
    nodes, edges = link_hybrid_layers(tf_nodes, tf_edges, k8s_nodes, k8s_edges)
    assert nodes == sorted([*tf_nodes, *k8s_nodes], key=lambda node: node.id)
    assert edges == [*tf_edges, *k8s_edges]
    assert identity_links(tf_nodes, k8s_nodes) == []


def test_pivot_marking_preserves_scores_and_flags(stack: AnalysisResult) -> None:
    k8s_nodes = {n.id: n for n in parse_kubernetes_yaml(K8S_YAML)[0]}
    merged = {n.id: n for n in stack.nodes}
    for node_id, node in k8s_nodes.items():
        assert merged[node_id].risk_score == node.risk_score
        assert node_flags(merged[node_id]) == node_flags(node)


# --------------------------------------------------------------------------- #
# Payload handling & analyzer integration
# --------------------------------------------------------------------------- #


def test_resolve_terraform_format() -> None:
    assert resolve_terraform_format("  {}", "auto") == "terraform_json"
    assert resolve_terraform_format('resource "a" "b" {}', "auto") == "terraform_hcl"
    assert resolve_terraform_format("{}", "terraform_hcl") == "terraform_hcl"
    with pytest.raises(HybridPayloadError, match="unsupported terraform_format"):
        resolve_terraform_format("{}", "hcl")


def test_envelope_auto_detection_and_analysis() -> None:
    envelope = json.dumps({"terraform": TF_HCL, "kubernetes": K8S_YAML})
    assert detect_format(envelope) == "hybrid"
    result = analyze_payload(envelope, scenario_name="env")
    assert result.source_format == "hybrid"
    assert (
        result.blast_radius_score == analyze_hybrid(TF_HCL, K8S_YAML).blast_radius_score
    )
    explicit = analyze_payload(envelope, "hybrid", "env")
    assert explicit.model_dump() == result.model_dump()


def test_envelope_accepts_terraform_plan_object_and_format() -> None:
    arn = "arn:aws:iam::1:role/app"
    plan = json.loads(_plan(("aws_iam_role.app", {"name": "app", "arn": arn})))
    k8s = _service_account("app", "ns", {"eks.amazonaws.com/role-arn": arn})
    envelope = {
        "terraform": plan,
        "kubernetes": k8s,
        "terraform_format": "terraform_json",
    }
    nodes, edges = parse_hybrid_payload(json.dumps(envelope))
    assert any(e.label == IRSA_LABEL for e in edges)
    assert {n.id for n in nodes} >= {"aws_iam_role.app"}


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ("{not json", "invalid JSON payload"),
        ('{"terraform": "x"}', "must be a JSON object"),
        ('["terraform", "kubernetes"]', "must be a JSON object"),
        ('{"terraform": "x", "kubernetes": 3}', "'kubernetes' must be a string"),
        ('{"terraform": 1, "kubernetes": "x"}', "'terraform' must be a string"),
        ('{"terraform": " ", "kubernetes": "x"}', "needs terraform and kubernetes"),
        (
            '{"terraform": "{}", "kubernetes": "x", "terraform_format": "hcl"}',
            "unsupported terraform_format",
        ),
    ],
)
def test_invalid_hybrid_envelopes(payload: str, message: str) -> None:
    with pytest.raises(HybridPayloadError, match=message):
        parse_hybrid_payload(payload)


def test_layer_parse_errors_propagate() -> None:
    with pytest.raises(TerraformPlanError):
        analyze_hybrid('resource "a" "b" {', K8S_YAML)
    with pytest.raises(ValueError, match="no supported Kubernetes objects"):
        analyze_hybrid(TF_HCL, "kind: ConfigMap\nmetadata: {name: x}")


def test_detect_format_recognizes_hcl_and_keeps_yaml() -> None:
    assert detect_format(TF_HCL) == "terraform_hcl"
    assert detect_format('# c\nresource "aws_s3_bucket" "b" {}') == "terraform_hcl"
    assert detect_format(K8S_YAML) == "kubernetes_yaml"
    assert detect_format('variable "x" {}') == "kubernetes_yaml"
