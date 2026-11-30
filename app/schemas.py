"""Typed Pydantic v2 contracts for the BlastRadius-IaC engine and REST API."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Provider = Literal["aws", "kubernetes", "generic"]
Category = Literal[
    "ingress",
    "compute",
    "iam",
    "storage",
    "database",
    "network",
    "k8s_workload",
    "k8s_rbac",
    "secret",
]
Exposure = Literal["public", "internal", "restricted"]
Severity = Literal["critical", "high", "medium", "low"]
PathSeverity = Literal["critical", "high", "medium"]
Relation = Literal[
    "exposes",
    "assumes",
    "grants",
    "reads",
    "writes",
    "routes_to",
    "binds",
    "depends_on",
    "allows",
]
SourceFormat = Literal["terraform_json", "kubernetes_yaml", "hybrid"]
RequestFormat = Literal["auto", "terraform_json", "kubernetes_yaml"]
MetadataValue = str | int | float | bool

MAX_PAYLOAD_CHARS = 5_000_000


class GraphNode(BaseModel):
    """A single infrastructure resource in the directed IaC graph."""

    model_config = ConfigDict(frozen=True)

    id: str
    label: str
    resource_type: str
    provider: Provider
    category: Category
    exposure: Exposure
    severity: Severity
    monthly_cost_usd: float = Field(default=0.0, ge=0.0)
    risk_score: int = Field(ge=0, le=100)
    metadata: dict[str, MetadataValue] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """A directed dependency, permission, or traffic relation between nodes."""

    model_config = ConfigDict(frozen=True)

    source: str
    target: str
    relation: Relation
    is_attack_vector: bool
    label: str


class AttackPath(BaseModel):
    """A critical path from an exposed entrypoint to a sensitive asset."""

    id: str
    title: str
    severity: PathSeverity
    nodes: list[str]
    edges: list[str]
    summary: str
    remediation_terraform: str
    remediation_opa_rego: str
    remediation_k8s: str


class BlastRadiusImpact(BaseModel):
    """Deterministic downstream impact if a given node is compromised."""

    origin_node_id: str
    affected_node_ids: list[str]
    blast_radius_score: int = Field(ge=0, le=100)
    max_depth: int = Field(ge=0)
    critical_assets_reached: list[str]


class FinOpsDriver(BaseModel):
    """A top monthly cost contributor with an optimization hint."""

    node_id: str
    label: str
    resource_type: str
    monthly_cost_usd: float
    optimization_hint: str


class FinOpsSummary(BaseModel):
    """Offline monthly cost estimation for an analyzed plan or manifest set."""

    total_monthly_cost_usd: float
    cost_by_category: dict[str, float]
    top_cost_drivers: list[FinOpsDriver]
    potential_savings_usd: float


class AnalysisResult(BaseModel):
    """Full deterministic analysis of a Terraform plan or Kubernetes manifests."""

    scenario_name: str
    source_format: SourceFormat
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    attack_paths: list[AttackPath]
    blast_radius_score: int = Field(ge=0, le=100)
    blast_impacts: dict[str, BlastRadiusImpact]
    finops: FinOpsSummary
    findings_count: int = Field(ge=0)


class AnalyzeRequest(BaseModel):
    """Request body for ad-hoc analysis of a user-supplied payload."""

    format: RequestFormat = "auto"
    payload: str = Field(min_length=1, max_length=MAX_PAYLOAD_CHARS)
    scenario_name: str = Field(default="custom-plan", min_length=1, max_length=120)


class DemoScenarioSummary(BaseModel):
    """Catalog entry for a built-in demo scenario."""

    id: str
    name: str
    tagline: str
    source_format: SourceFormat
    description: str
    blast_radius_score: int = Field(ge=0, le=100)
    monthly_cost_usd: float
    attack_path_count: int = Field(ge=0)
