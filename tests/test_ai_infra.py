"""AI-Infra & multi-cloud parsing: OIDC, workload identity, vectors, state, GPUs."""

import json
from typing import Any

import pytest

from app.engine import finops
from app.engine.analyzer import analyze_payload
from app.engine.graph import node_flags
from app.engine.hcl_parser import parse_terraform_hcl
from app.engine.k8s_parser import gpu_model, k8s_id, parse_kubernetes_yaml
from app.engine.terraform_parser import (
    gcp_role_action,
    github_oidc_subjects,
    is_wildcard_federation_member,
    parse_terraform_json,
    provider_for,
)
from app.schemas import GraphEdge, GraphNode

Graph = tuple[list[GraphNode], list[GraphEdge]]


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


def _nodes(graph: Graph) -> dict[str, GraphNode]:
    return {node.id: node for node in graph[0]}


def _edges(graph: Graph) -> dict[tuple[str, str], str]:
    return {(edge.source, edge.target): edge.relation for edge in graph[1]}


GITHUB_HOST = "token.actions.githubusercontent.com"


def _github_trust(condition: dict[str, Any] | None) -> str:
    statement: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": {"Federated": f"arn:aws:iam::1:oidc-provider/{GITHUB_HOST}"},
        "Action": "sts:AssumeRoleWithWebIdentity",
    }
    if condition is not None:
        statement["Condition"] = condition
    return json.dumps({"Statement": [statement]})


SUB = "token.actions.githubusercontent.com:sub"


# --------------------------------------------------------------------------- #
# Providers
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("resource_type", "provider"),
    [
        ("aws_s3_bucket", "aws"),
        ("google_storage_bucket", "gcp"),
        ("azurerm_storage_account", "azure"),
        ("random_id", "generic"),
    ],
)
def test_provider_for(resource_type: str, provider: str) -> None:
    assert provider_for(resource_type) == provider


# --------------------------------------------------------------------------- #
# GitHub Actions OIDC trust
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("condition", "subjects", "wildcard"),
    [
        ({"StringLike": {SUB: "repo:acme/*"}}, "repo:acme/*", True),
        ({"StringLike": {SUB: "repo:acme/infra:*"}}, "repo:acme/infra:*", True),
        ({"StringLike": {SUB: ["*"]}}, "*", True),
        (None, "<unrestricted>", True),
        (
            {"StringEquals": {SUB: "repo:acme/infra:environment:prod"}},
            "repo:acme/infra:environment:prod",
            False,
        ),
        (
            {
                "StringEquals": {
                    SUB: ["repo:a/b:ref:refs/heads/main", "repo:a/c:pull_request"]
                }
            },
            "repo:a/b:ref:refs/heads/main,repo:a/c:pull_request",
            False,
        ),
    ],
)
def test_github_oidc_wildcard_detection(
    condition: dict[str, Any] | None, subjects: str, wildcard: bool
) -> None:
    plan = _plan(
        (
            "aws_iam_role.deploy",
            {"name": "deploy", "assume_role_policy": _github_trust(condition)},
        )
    )
    node = _nodes(parse_terraform_json(plan))["aws_iam_role.deploy"]
    assert node.metadata["github_oidc_subjects"] == subjects
    assert ("wildcard_oidc_trust" in node_flags(node)) is wildcard
    assert (node.exposure == "public") is wildcard


def test_non_github_trust_is_ignored() -> None:
    lambda_trust = json.dumps(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ]
        }
    )
    assert github_oidc_subjects(lambda_trust) == (False, [])
    assert github_oidc_subjects("{broken") == (False, [])
    eks = json.dumps(
        {
            "Statement": [
                {
                    "Principal": {"Federated": "arn:aws:iam::1:oidc-provider/oidc.eks"},
                    "Action": "sts:AssumeRoleWithWebIdentity",
                }
            ]
        }
    )
    assert github_oidc_subjects(eks) == (False, [])


def test_oidc_provider_federates_into_role() -> None:
    plan = json.loads(
        _plan(
            (
                "aws_iam_openid_connect_provider.github",
                {"url": "https://token.actions.githubusercontent.com"},
            ),
            ("aws_iam_role.deploy", {"name": "deploy"}),
        )
    )
    plan["configuration"] = {
        "root_module": {
            "resources": [
                {
                    "address": "aws_iam_role.deploy",
                    "mode": "managed",
                    "expressions": {
                        "assume_role_policy": {
                            "references": ["aws_iam_openid_connect_provider.github.arn"]
                        }
                    },
                }
            ]
        }
    }
    graph = parse_terraform_json(json.dumps(plan))
    provider = "aws_iam_openid_connect_provider.github"
    oidc_url = str(_nodes(graph)[provider].metadata["oidc_url"])
    assert oidc_url.endswith("githubusercontent.com")
    assert _edges(graph)[(provider, "aws_iam_role.deploy")] == "assumes"


# --------------------------------------------------------------------------- #
# Terraform state buckets
# --------------------------------------------------------------------------- #


def test_state_bucket_controls_inline_standalone_and_missing() -> None:
    hcl = """
resource "aws_s3_bucket" "prod" {
  bucket = "acme-tfstate-prod"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "prod" {
  bucket = aws_s3_bucket.prod.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket" "legacy" {
  bucket = "legacy-terraform_state"
  versioning {
    enabled = true
  }
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}

resource "aws_s3_bucket" "assets" {
  bucket = "acme-static-assets"
}
"""
    nodes = _nodes(parse_terraform_hcl(hcl))
    prod = nodes["aws_s3_bucket.prod"]
    assert prod.metadata["terraform_state"] is True
    assert prod.metadata["sse_kms"] is True
    assert node_flags(prod)[-1:] == ["unversioned_state_bucket"]
    assert "unencrypted_state_bucket" not in node_flags(prod)
    legacy = nodes["aws_s3_bucket.legacy"]
    assert legacy.metadata["versioning"] is True
    assert "unencrypted_state_bucket" in node_flags(legacy)
    assert "unversioned_state_bucket" not in node_flags(legacy)
    assets = nodes["aws_s3_bucket.assets"]
    assert "terraform_state" not in assets.metadata
    assert "unencrypted_state_bucket" not in node_flags(assets)


# --------------------------------------------------------------------------- #
# RAG: API Gateway, vector stores, AI IAM, GCP
# --------------------------------------------------------------------------- #


def test_api_route_authorization() -> None:
    graph = parse_terraform_json(
        _plan(
            ("aws_apigatewayv2_route.open", {"route_key": "POST /q"}),
            (
                "aws_apigatewayv2_route.jwt",
                {"route_key": "POST /q", "authorization_type": "JWT"},
            ),
        )
    )
    nodes = _nodes(graph)
    open_route = nodes["aws_apigatewayv2_route.open"]
    assert open_route.exposure == "public"
    assert node_flags(open_route) == ["unauthenticated_api_route"]
    assert open_route.category == "ingress"
    assert node_flags(nodes["aws_apigatewayv2_route.jwt"]) == []


def test_private_encrypted_vector_stores_are_clean() -> None:
    graph = parse_terraform_json(
        _plan(
            (
                "aws_opensearch_domain.private",
                {
                    "domain_name": "vectors",
                    "vpc_options": [{"subnet_ids": ["subnet-1"]}],
                    "encrypt_at_rest": [{"enabled": True}],
                },
            ),
            ("aws_opensearch_domain.bare", {"domain_name": "bare"}),
            (
                "google_vertex_ai_index_endpoint.psc",
                {"display_name": "psc", "public_endpoint_enabled": False},
            ),
        )
    )
    nodes = _nodes(graph)
    private = nodes["aws_opensearch_domain.private"]
    assert node_flags(private) == []
    assert private.exposure == "internal"
    assert private.metadata["vector_search"] is False
    bare = nodes["aws_opensearch_domain.bare"]
    assert node_flags(bare) == ["public_vector_db", "unencrypted_vector_db"]
    assert bare.metadata["instance_type"] == "unknown"
    assert node_flags(nodes["google_vertex_ai_index_endpoint.psc"]) == []


def test_gcs_bucket_with_cmek_is_clean() -> None:
    graph = parse_terraform_json(
        _plan(
            (
                "google_storage_bucket.cmek",
                {
                    "name": "corpus",
                    "uniform_bucket_level_access": True,
                    "encryption": [{"default_kms_key_name": "projects/p/keys/k"}],
                },
            ),
            ("google_storage_bucket.plain", {"name": "plain"}),
        )
    )
    nodes = _nodes(graph)
    cmek = nodes["google_storage_bucket.cmek"]
    assert cmek.provider == "gcp"
    assert cmek.metadata["cmek"] is True
    assert node_flags(cmek) == []
    assert node_flags(nodes["google_storage_bucket.plain"]) == ["storage_without_cmk"]


@pytest.mark.parametrize(
    ("role", "action"),
    [
        ("roles/storage.objectAdmin", "storage:objectAdmin"),
        ("roles/aiplatform.admin", "aiplatform:admin"),
        ("roles/owner", "owner:*"),
    ],
)
def test_gcp_role_action(role: str, action: str) -> None:
    assert gcp_role_action(role) == action


def test_gcp_project_roles_flag_and_grant_project_wide_access() -> None:
    graph = parse_terraform_json(
        _plan(
            (
                "google_project_iam_member.viewer",
                {"role": "roles/storage.objectViewer"},
            ),
            ("google_project_iam_member.admin", {"role": "roles/storage.admin"}),
            ("google_project_iam_member.vertex", {"role": "roles/aiplatform.user"}),
            ("google_storage_bucket.corpus", {"name": "corpus"}),
            ("google_vertex_ai_index.idx", {"display_name": "idx"}),
        )
    )
    nodes, edges = _nodes(graph), _edges(graph)
    assert node_flags(nodes["google_project_iam_member.viewer"]) == []
    assert node_flags(nodes["google_project_iam_member.admin"]) == [
        "gcp_broad_project_role"
    ]
    assert node_flags(nodes["google_project_iam_member.vertex"]) == []
    bucket = "google_storage_bucket.corpus"
    assert edges[("google_project_iam_member.viewer", bucket)] == "reads"
    assert edges[("google_project_iam_member.admin", bucket)] == "writes"
    vertex = ("google_project_iam_member.vertex", "google_vertex_ai_index.idx")
    assert edges[vertex] == "reads"


def test_bedrock_wildcard_flags_ai_access_but_scoped_invoke_does_not() -> None:
    def policy(*actions: str) -> str:
        return json.dumps({"Statement": [{"Action": list(actions), "Resource": "*"}]})

    graph = parse_terraform_json(
        _plan(
            ("aws_iam_policy.wild", {"policy": policy("bedrock:*")}),
            ("aws_iam_policy.scoped", {"policy": policy("bedrock:InvokeModel")}),
        )
    )
    nodes = _nodes(graph)
    assert "broad_ai_model_access" in node_flags(nodes["aws_iam_policy.wild"])
    assert "broad_ai_model_access" not in node_flags(nodes["aws_iam_policy.scoped"])


@pytest.mark.parametrize(
    ("member", "wildcard"),
    [
        ("principalSet://iam.googleapis.com/p/pools/aws/attribute.aws_account/1", True),
        ("principalSet://iam.googleapis.com/p/pools/aws/*", True),
        (
            "principalSet://iam.googleapis.com/p/attribute.aws_role/x/assumed-role/a",
            False,
        ),
        ("serviceAccount:x@p.iam.gserviceaccount.com", False),
    ],
)
def test_wildcard_federation_member(member: str, wildcard: bool) -> None:
    assert is_wildcard_federation_member(member) is wildcard


def test_scoped_workload_identity_links_only_the_named_role() -> None:
    hcl = """
resource "aws_iam_role" "rag" {
  name = "rag-orchestrator"
}

resource "aws_iam_role" "other" {
  name = "billing"
}

resource "google_service_account" "vertex" {
  account_id = "vertex"
  project    = "p"
}

resource "google_service_account_iam_member" "wif" {
  service_account_id = google_service_account.vertex.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/p/attribute.aws_role/arn:aws:sts::1:assumed-role/rag-orchestrator"
}

resource "google_service_account_iam_member" "token" {
  service_account_id = google_service_account.vertex.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "user:dev@example.com"
}
"""
    graph = parse_terraform_hcl(hcl)
    nodes, edges = _nodes(graph), _edges(graph)
    account = "google_service_account.vertex"
    assert edges[("aws_iam_role.rag", account)] == "assumes"
    assert ("aws_iam_role.other", account) not in edges
    assert node_flags(nodes["google_service_account_iam_member.wif"]) == []
    token = nodes["google_service_account_iam_member.token"]
    assert "workload_identity_member" not in token.metadata
    assert token.provider == "gcp"


# --------------------------------------------------------------------------- #
# Kubernetes GPU workloads
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("selector", "model"),
    [
        ({"nvidia.com/gpu.product": "NVIDIA-H100-80GB-HBM3"}, "h100"),
        ({"cloud.google.com/gke-accelerator": "nvidia-l4"}, "l4"),
        ({"karpenter.k8s.aws/instance-gpu-name": "l40s"}, "l40s"),
        ({"accelerator": "nvidia-tesla-t4"}, "t4"),
        ({"kubernetes.io/arch": "amd64"}, "unknown"),
        ({}, "unknown"),
    ],
)
def test_gpu_model_from_node_selector(selector: dict[str, str], model: str) -> None:
    assert gpu_model({"nodeSelector": selector}) == model


def _gpu_deployment(name: str, replicas: int, gpu: object, selector: str = "") -> str:
    node_selector = (
        f"\n      nodeSelector:\n        nvidia.com/gpu.product: {selector}"
        if selector
        else ""
    )
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: ml
spec:
  replicas: {replicas}
  template:
    metadata:
      labels:
        app: {name}
    spec:{node_selector}
      containers:
        - name: main
          resources:
            requests:
              amd.com/gpu: {gpu}
---"""


def test_gpu_requests_autoscalers_and_flags() -> None:
    manifest = "".join(
        (
            _gpu_deployment("fixed", 4, 2, "NVIDIA-A100-SXM4-80GB"),
            _gpu_deployment("hpa", 4, 1),
            _gpu_deployment("keda", 3, 1),
            _gpu_deployment("small", 2, 1),
            _gpu_deployment("cpu", 5, "bogus"),
            """
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: hpa
  namespace: ml
spec:
  scaleTargetRef:
    kind: Deployment
    name: hpa
---
apiVersion: keda.sh/v1alpha1
kind: ScaledObject
metadata:
  name: keda
  namespace: ml
spec:
  scaleTargetRef:
    name: keda
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: dangling
  namespace: ml
spec: {}
""",
        )
    )
    nodes = _nodes(parse_kubernetes_yaml(manifest))

    def workload(name: str) -> GraphNode:
        return nodes[k8s_id("Deployment", "ml", name)]

    fixed = workload("fixed")
    assert fixed.metadata["gpu_per_pod"] == 2
    assert fixed.metadata["gpu_model"] == "a100"
    assert "gpu_overprovisioned" in node_flags(fixed)
    for name in ("hpa", "keda"):
        assert workload(name).metadata["autoscaled"] is True
        assert "gpu_overprovisioned" not in node_flags(workload(name))
    assert workload("hpa").metadata["gpu_model"] == "unknown"
    assert "gpu_overprovisioned" not in node_flags(workload("small"))
    assert "gpu_per_pod" not in workload("cpu").metadata


def test_autoscaler_only_manifest_has_no_graph_objects() -> None:
    manifest = """
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: x
spec:
  scaleTargetRef:
    name: x
"""
    with pytest.raises(ValueError, match="no supported Kubernetes objects"):
        parse_kubernetes_yaml(manifest)


# --------------------------------------------------------------------------- #
# FinOps: GPUs, vector stores, GCS
# --------------------------------------------------------------------------- #


def _node(resource_type: str, category: Any, **metadata: Any) -> GraphNode:
    return GraphNode(
        id=f"{resource_type}.x",
        label="x",
        resource_type=resource_type,
        provider="generic",
        category=category,
        exposure="internal",
        severity="low",
        risk_score=0,
        metadata=metadata,
    )


def test_gpu_month_uses_catalog_price_or_fallback() -> None:
    assert finops.gpu_month("l4") == pytest.approx(0.805 * 730)
    assert finops.gpu_month("unknown") == finops.K8S_GPU_MONTH
    assert round(finops.K8S_GPU_MONTH, 2) == round(4.096 * 730, 2)


def test_gpu_workload_cost_and_hints() -> None:
    meta = {"cpu_request_cores": 1.0, "memory_request_gib": 4.0}
    plain = _node("Deployment", "k8s_workload", replicas=4, **meta)
    gpu = _node(
        "Deployment",
        "k8s_workload",
        replicas=4,
        gpu_per_pod=2,
        gpu_model="h100",
        **meta,
    )
    base = 23.07 + 4 * 3.10
    assert finops.estimate_node_cost(plain) == pytest.approx(4 * base, abs=0.01)
    expected = 4 * (base + 2 * 12.29 * 730)
    assert finops.estimate_node_cost(gpu) == pytest.approx(expected, abs=0.01)
    costed = gpu.model_copy(update={"monthly_cost_usd": expected})
    hint, saving = finops.optimization_for(costed, [costed])
    assert hint.startswith("8x H100 GPUs pinned by 4 fixed replicas")
    assert saving == pytest.approx(expected * 0.5 * 0.6)
    scaled = costed.model_copy(
        update={"metadata": {**costed.metadata, "autoscaled": True}}
    )
    assert finops.optimization_for(scaled, [scaled]) == (
        "Pack H100 inference with MIG / time-slicing; right-size.",
        0.0,
    )


def test_opensearch_and_gcs_costs_and_hints() -> None:
    domain = _node(
        "aws_opensearch_domain",
        "database",
        instance_type="r6g.xlarge.search",
        instance_count=3,
        volume_size=200,
    )
    assert finops.estimate_node_cost(domain) == pytest.approx(814.65, abs=0.01)
    fallback = _node("aws_opensearch_domain", "database", instance_type="z.search")
    assert finops.estimate_node_cost(fallback) == pytest.approx(
        0.167 * 730 + 10 * 0.135, abs=0.01
    )
    costed = domain.model_copy(update={"monthly_cost_usd": 814.65})
    assert finops.optimization_for(costed, [costed])[1] == pytest.approx(814.65 * 0.28)
    bucket = _node("google_storage_bucket", "storage")
    assert finops.estimate_node_cost(bucket) == pytest.approx(10.0)
    bucket = bucket.model_copy(update={"monthly_cost_usd": 10.0})
    hint, saving = finops.optimization_for(bucket, [bucket])
    assert "Autoclass" in hint
    assert saving == pytest.approx(3.0)


def test_hcl_and_json_agree_on_ai_infra_flags() -> None:
    hcl = """
resource "aws_iam_role" "deploy" {
  name = "deploy"
  assume_role_policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = {
        Federated = "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"
      }
      Condition = {
        StringLike = {
          "token.actions.githubusercontent.com:sub" = "repo:acme/*"
        }
      }
    }]
  })
}
"""
    result = analyze_payload(hcl)
    assert result.source_format == "terraform_hcl"
    node = next(n for n in result.nodes if n.id == "aws_iam_role.deploy")
    assert node_flags(node) == ["wildcard_oidc_trust"]
    assert result.attack_paths[0].nodes == ["aws_iam_role.deploy"]
