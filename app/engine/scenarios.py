"""Built-in demo scenarios backed by real Terraform plan JSON / Kubernetes YAML.

Each scenario payload lives in ``app/engine/fixtures`` and is analyzed through
the exact same parsing pipeline as user-submitted payloads.
"""

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app.engine.analyzer import analyze_payload
from app.schemas import (
    AnalysisResult,
    DemoScenarioSummary,
    DiffSample,
    HybridSample,
    RequestFormat,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@dataclass(frozen=True)
class Scenario:
    """Static catalog metadata for a demo scenario."""

    id: str
    name: str
    tagline: str
    description: str
    fixture: str
    format: RequestFormat


SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        id="public-s3-overprivileged-lambda",
        name="Public S3 + Over-Privileged Lambda",
        tagline="Anonymous Function URL to iam:* and production data",
        description=(
            "An unauthenticated Lambda Function URL invokes a function whose "
            "execution role carries a legacy inline policy with iam:*, s3:*, and "
            'rds:* on Resource "*", next to a public-read export bucket, a '
            "Secrets Manager credential, and the production RDS instance."
        ),
        fixture="public_s3_overprivileged_lambda.tfplan.json",
        format="terraform_json",
    ),
    Scenario(
        id="exposed-k8s-pod-cluster-admin",
        name="Exposed K8s Pod to cluster-admin",
        tagline="Internet Ingress to cluster-admin and production secrets",
        description=(
            "A public Ingress and LoadBalancer Service front a privileged "
            "Deployment with no NetworkPolicy whose ServiceAccount is bound to "
            "cluster-admin, putting every Secret in the cluster (including "
            "production database credentials) one token away."
        ),
        fixture="exposed_k8s_pod_cluster_admin.yaml",
        format="kubernetes_yaml",
    ),
    Scenario(
        id="multi-az-rds-nat-cost-spike",
        name="Multi-AZ RDS + NAT Gateway Cost Spike",
        tagline="Oversized Multi-AZ RDS, 3x NAT, and 0.0.0.0/0:5432",
        description=(
            "A plan that upsizes the checkout database to Multi-AZ "
            "db.r6g.4xlarge, adds one NAT Gateway per AZ behind a public ALB, "
            "and leaves a temporary 0.0.0.0/0:5432 security group rule on the "
            "primary database."
        ),
        fixture="multi_az_rds_nat_cost_spike.tfplan.json",
        format="terraform_json",
    ),
    Scenario(
        id="rag-vectordb-bedrock-vertex",
        name="Exposed RAG Vector DB + Bedrock / Vertex AI",
        tagline="Open API route to bedrock:*, public vectors, and Vertex admin",
        description=(
            "An unauthenticated API Gateway route invokes a RAG orchestrator "
            'whose role grants bedrock:*, s3:*, and es:* on Resource "*", next '
            "to a public, unencrypted OpenSearch k-NN vector domain. Account-wide "
            "Workload Identity Federation lets the role impersonate a GCP service "
            "account holding Vertex AI admin and project-wide storage admin over "
            "a CMEK-less corpus bucket and a public Vector Search endpoint."
        ),
        fixture="rag_vectordb_bedrock_vertex.tfplan.json",
        format="terraform_json",
    ),
    Scenario(
        id="unencrypted-tfstate-wildcard-oidc",
        name="Unencrypted TF State + Wildcard CI/CD OIDC",
        tagline="Any acme-corp repo to iam:*, state, locks, and KMS",
        description=(
            "A GitHub Actions OIDC role trusts repo:acme-corp/* with no branch or "
            "environment pin and carries iam:*, s3:*, dynamodb:*, and kms:* on "
            'Resource "*", so any workflow in the org can rewrite the '
            "unencrypted, unversioned production Terraform state bucket, its "
            "DynamoDB lock table, the platform KMS key, and the deploy secret."
        ),
        fixture="unencrypted_tfstate_wildcard_oidc.tfplan.json",
        format="terraform_json",
    ),
    Scenario(
        id="k8s-gpu-inference-finops-spike",
        name="K8s GPU Inference FinOps Spike",
        tagline="24 fixed A100s behind a public, privileged vLLM pod",
        description=(
            "A public Ingress and LoadBalancer front a privileged vLLM Deployment "
            "pinned to 6 fixed replicas x 4 A100 GPUs with no NetworkPolicy. Its "
            "auto-mounted ServiceAccount token is bound to a cluster-wide "
            "secret-reader, exposing model-registry, model-cache, and payments "
            "secrets, while a NodePort publishes the GPU metrics exporter."
        ),
        fixture="k8s_gpu_inference_finops_spike.yaml",
        format="kubernetes_yaml",
    ),
)

SCENARIO_INDEX: dict[str, Scenario] = {scenario.id: scenario for scenario in SCENARIOS}


class UnknownScenarioError(KeyError):
    """Raised when a scenario id is not part of the built-in catalog."""


def get_scenario(scenario_id: str) -> Scenario:
    """Return catalog metadata or raise ``UnknownScenarioError``."""
    try:
        return SCENARIO_INDEX[scenario_id]
    except KeyError as exc:
        raise UnknownScenarioError(scenario_id) from exc


def load_payload(scenario: Scenario) -> str:
    """Read the raw fixture payload for a scenario."""
    return (FIXTURES_DIR / scenario.fixture).read_text(encoding="utf-8")


@lru_cache(maxsize=len(SCENARIOS))
def analyze_scenario(scenario_id: str) -> AnalysisResult:
    """Analyze a built-in scenario (cached; the engine is deterministic)."""
    scenario = get_scenario(scenario_id)
    return analyze_payload(load_payload(scenario), scenario.format, scenario.id)


def summarize(scenario: Scenario) -> DemoScenarioSummary:
    """Build a catalog card from the live analysis of a scenario."""
    result = analyze_scenario(scenario.id)
    return DemoScenarioSummary(
        id=scenario.id,
        name=scenario.name,
        tagline=scenario.tagline,
        source_format=result.source_format,
        description=scenario.description,
        blast_radius_score=result.blast_radius_score,
        monthly_cost_usd=result.finops.total_monthly_cost_usd,
        attack_path_count=len(result.attack_paths),
    )


def list_scenarios() -> list[DemoScenarioSummary]:
    """Catalog of all built-in scenarios in a stable order."""
    return [summarize(scenario) for scenario in SCENARIOS]


PR_SAMPLE_SCENARIO_ID = "exposed-k8s-pod-cluster-admin"
PR_SAMPLE_HEAD_FIXTURE = "exposed_k8s_pod_cluster_admin.pr_head.yaml"


def load_pr_sample() -> DiffSample:
    """Built-in Before/After PR pair: closes cluster-admin, opens secret-reader."""
    base = get_scenario(PR_SAMPLE_SCENARIO_ID)
    head_payload = (FIXTURES_DIR / PR_SAMPLE_HEAD_FIXTURE).read_text(encoding="utf-8")
    return DiffSample(
        title="PR #482: harden reporting-api, add billing-export",
        description=(
            "Replaces the reporting-api cluster-admin binding with a namespaced "
            "read-only Role and drops the public LoadBalancer, but ships a new "
            "public billing-export workload bound to a cluster-wide secret-reader."
        ),
        base_name="main",
        head_name="pr-482-billing-export",
        base_format=base.format,
        head_format="kubernetes_yaml",
        base_payload=load_payload(base),
        head_payload=head_payload,
    )


HYBRID_SAMPLE_TERRAFORM_FIXTURE = "hybrid_eks_irsa.tf"
HYBRID_SAMPLE_KUBERNETES_FIXTURE = "hybrid_eks_irsa.yaml"
HYBRID_SAMPLE_NAME = "hybrid-eks-irsa"


def load_hybrid_sample() -> HybridSample:
    """Built-in EKS IRSA stack: Ingress -> Pod -> ServiceAccount -> IAM -> data.

    Deliberately kept out of ``SCENARIOS``: it is a loader sample for the
    cross-layer identity pivot view, not a catalog scenario.
    """
    terraform = (FIXTURES_DIR / HYBRID_SAMPLE_TERRAFORM_FIXTURE).read_text("utf-8")
    kubernetes = (FIXTURES_DIR / HYBRID_SAMPLE_KUBERNETES_FIXTURE).read_text("utf-8")
    envelope = {
        "terraform": terraform,
        "kubernetes": kubernetes,
        "terraform_format": "terraform_hcl",
    }
    return HybridSample(
        title="Hybrid EKS IRSA: Ingress to IAM to RDS / S3",
        description=(
            "A public Ingress and a LoadBalancer Service front EKS workloads whose "
            "ServiceAccounts federate into AWS IAM roles via IRSA (exact role-arn "
            "annotation and a namespace-wide trust wildcard), reaching the orders "
            "RDS instance, the invoices S3 bucket, and a Secrets Manager credential."
        ),
        scenario_name=HYBRID_SAMPLE_NAME,
        terraform_format="terraform_hcl",
        terraform_payload=terraform,
        kubernetes_payload=kubernetes,
        envelope_payload=json.dumps(envelope, indent=2),
    )
