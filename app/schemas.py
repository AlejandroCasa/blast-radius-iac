"""Typed Pydantic v2 contracts for the BlastRadius-IaC engine and REST API."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

Provider = Literal["aws", "gcp", "azure", "kubernetes", "generic"]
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
SourceFormat = Literal["terraform_json", "terraform_hcl", "kubernetes_yaml", "hybrid"]
RequestFormat = Literal[
    "auto", "terraform_json", "terraform_hcl", "kubernetes_yaml", "hybrid"
]
TerraformFormat = Literal["auto", "terraform_json", "terraform_hcl"]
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


class HybridAnalyzeRequest(BaseModel):
    """Request body pairing a Terraform layer with a Kubernetes YAML layer."""

    terraform_payload: str = Field(min_length=1, max_length=MAX_PAYLOAD_CHARS)
    kubernetes_payload: str = Field(min_length=1, max_length=MAX_PAYLOAD_CHARS)
    terraform_format: TerraformFormat = "auto"
    scenario_name: str = Field(default="hybrid-stack", min_length=1, max_length=120)


class HybridSample(HybridAnalyzeRequest):
    """Built-in EKS IRSA stack for the 1-click cross-layer cockpit loader.

    ``envelope_payload`` is the same stack as a ``{"terraform", "kubernetes"}``
    JSON envelope, ready for ``POST /api/v1/analyze`` with ``format="hybrid"``
    (and therefore re-playable by the What-If simulator).
    """

    title: str
    description: str
    envelope_payload: str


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


# --------------------------------------------------------------------------- #
# Snapshots (SQLite WAL persistence)
# --------------------------------------------------------------------------- #

DiffStatus = Literal["improved", "regressed", "unchanged"]
DiffMode = Literal["snapshots", "inline"]


class SnapshotSummary(BaseModel):
    """Listing entry for a persisted analysis snapshot."""

    id: str
    payload_sha256: str = Field(min_length=64, max_length=64)
    scenario_name: str
    source_format: SourceFormat
    blast_radius_score: int = Field(ge=0, le=100)
    monthly_cost_usd: float
    attack_path_count: int = Field(ge=0)
    created_at: datetime


class SnapshotDetail(SnapshotSummary):
    """A persisted snapshot including its full analysis result."""

    result: AnalysisResult


# --------------------------------------------------------------------------- #
# Structural graph diff
# --------------------------------------------------------------------------- #


class NodeChange(BaseModel):
    """A node present in both graphs whose risk, exposure, or cost changed."""

    id: str
    label: str
    changed_fields: list[str]
    base_risk_score: int
    head_risk_score: int
    base_exposure: Exposure
    head_exposure: Exposure
    base_monthly_cost_usd: float
    head_monthly_cost_usd: float


class GraphDiffResult(BaseModel):
    """Deterministic structural, attack-path, and FinOps delta (head - base)."""

    added_nodes: list[GraphNode]
    removed_nodes: list[GraphNode]
    changed_nodes: list[NodeChange]
    added_edges: list[GraphEdge]
    removed_edges: list[GraphEdge]
    new_attack_paths: list[AttackPath]
    resolved_attack_paths: list[AttackPath]
    persisting_attack_paths: list[AttackPath]
    base_blast_score: int
    head_blast_score: int
    blast_radius_delta: int
    base_monthly_cost_usd: float
    head_monthly_cost_usd: float
    finops_delta_usd: float
    base_potential_savings_usd: float
    head_potential_savings_usd: float
    potential_savings_delta_usd: float
    status: DiffStatus


class DiffRequest(BaseModel):
    """Diff two persisted snapshots by id, or two inline payloads.

    Exactly one mode must be supplied: ``base_snapshot_id`` + ``head_snapshot_id``
    or ``base_payload`` + ``head_payload``. Mode resolution is performed by
    :meth:`mode` so the API can answer ambiguous requests with ``400``.
    """

    base_snapshot_id: str | None = Field(default=None, min_length=1, max_length=64)
    head_snapshot_id: str | None = Field(default=None, min_length=1, max_length=64)
    base_payload: str | None = Field(default=None, max_length=MAX_PAYLOAD_CHARS)
    head_payload: str | None = Field(default=None, max_length=MAX_PAYLOAD_CHARS)
    base_format: RequestFormat = "auto"
    head_format: RequestFormat = "auto"
    base_name: str = Field(default="base", min_length=1, max_length=120)
    head_name: str = Field(default="head", min_length=1, max_length=120)

    def mode(self) -> DiffMode:
        """Resolve the request mode or raise ``ValueError`` if ambiguous."""
        ids = (self.base_snapshot_id, self.head_snapshot_id)
        payloads = (self.base_payload, self.head_payload)
        has_ids = any(value is not None for value in ids)
        has_payloads = any(value is not None for value in payloads)
        if has_ids and has_payloads:
            raise ValueError("supply either snapshot ids or inline payloads, not both")
        if has_ids and None not in ids:
            return "snapshots"
        if has_payloads and None not in payloads:
            return "inline"
        raise ValueError(
            "supply both base_snapshot_id and head_snapshot_id, "
            "or both base_payload and head_payload"
        )


class DiffSample(BaseModel):
    """A built-in Before/After pull-request pair for the cockpit comparator."""

    title: str
    description: str
    base_name: str
    head_name: str
    base_format: RequestFormat
    head_format: RequestFormat
    base_payload: str
    head_payload: str


class DiffResponse(BaseModel):
    """Both analyses plus their deterministic structural diff."""

    base_snapshot_id: str | None
    head_snapshot_id: str | None
    base: AnalysisResult
    head: AnalysisResult
    diff: GraphDiffResult


# --------------------------------------------------------------------------- #
# Declarative catalogs & OPA/Rego policy export
# --------------------------------------------------------------------------- #

RegoExportTarget = Literal["all", "terraform", "kubernetes"]
RegoInputMode = Literal["document", "combined"]
RegoModuleName = Literal[
    "terraform.rego", "kubernetes.rego", "kubernetes_combined.rego"
]


class CatalogInfo(BaseModel):
    """Version and entry counts of one packaged YAML catalog."""

    name: str
    file: str
    version: str
    counts: dict[str, int]


class CatalogMetadata(BaseModel):
    """Every packaged catalog that drives scoring, FinOps, and remediation."""

    catalogs: list[CatalogInfo]


class RegoPolicyFile(BaseModel):
    """One Rego v1 module of an exported Conftest policy bundle."""

    filename: RegoModuleName
    package: str
    input_mode: RegoInputMode
    rule_ids: list[str]
    conftest_command: str
    content: str


class RegoBundle(BaseModel):
    """A deterministic Conftest policy bundle generated from the catalog."""

    target: RegoExportTarget
    scenario_id: str | None
    catalog_version: str
    files: list[RegoPolicyFile]


# --------------------------------------------------------------------------- #
# What-If remediation simulator
# --------------------------------------------------------------------------- #

WhatIfCategory = Literal["security", "finops", "both"]
WhatIfSource = Literal["scenario", "payload"]
ToggleId = Annotated[str, Field(min_length=1, max_length=64)]

MAX_ACTIVE_TOGGLES = 64


class WhatIfToggle(BaseModel):
    """A remediation that can be simulated against an analyzed graph."""

    id: str
    label: str
    category: WhatIfCategory
    description: str
    affected_node_ids: list[str]
    estimated_score_delta: int
    estimated_savings_usd: float


class WhatIfRequest(BaseModel):
    """Simulate remediation toggles on a built-in scenario or an inline payload.

    Exactly one source must be supplied: ``scenario_id`` or ``payload``. Source
    resolution is performed by :meth:`source` so the API can answer ambiguous
    requests with ``400``.
    """

    scenario_id: str | None = Field(default=None, min_length=1, max_length=120)
    payload: str | None = Field(default=None, max_length=MAX_PAYLOAD_CHARS)
    format: RequestFormat = "auto"
    scenario_name: str = Field(default="custom-plan", min_length=1, max_length=120)
    active_toggles: list[ToggleId] = Field(
        default_factory=list, max_length=MAX_ACTIVE_TOGGLES
    )

    def source(self) -> WhatIfSource:
        """Resolve the request source or raise ``ValueError`` if ambiguous."""
        has_scenario = self.scenario_id is not None
        has_payload = self.payload is not None
        if has_scenario == has_payload:
            raise ValueError("supply exactly one of scenario_id or payload")
        return "scenario" if has_scenario else "payload"


class WhatIfCatalog(BaseModel):
    """Baseline summary plus every remediation toggle applicable to it."""

    scenario_name: str
    baseline_score: int = Field(ge=0, le=100)
    baseline_attack_path_count: int = Field(ge=0)
    baseline_monthly_cost_usd: float
    available_toggles: list[WhatIfToggle]


class WhatIfResponse(BaseModel):
    """Baseline vs simulated score, attack paths, and FinOps after remediation."""

    scenario_name: str
    baseline_score: int = Field(ge=0, le=100)
    simulated_score: int = Field(ge=0, le=100)
    score_delta: int
    baseline_attack_path_count: int = Field(ge=0)
    simulated_attack_path_count: int = Field(ge=0)
    baseline_monthly_cost_usd: float
    simulated_monthly_cost_usd: float
    monthly_savings_usd: float
    resolved_path_ids: list[str]
    available_toggles: list[WhatIfToggle]
    active_toggles: list[str]
    simulated: AnalysisResult


# --------------------------------------------------------------------------- #
# PR Security & FinOps Brief export
# --------------------------------------------------------------------------- #

BriefSource = Literal["scenario", "payload", "snapshots", "inline"]
BriefMode = Literal["analysis", "diff"]
SvgSource = Literal["client", "generated"]

MAX_SVG_CHARS = 2_000_000


class BriefRequest(DiffRequest):
    """Export a GitHub PR-ready Markdown brief for one analysis or a PR diff.

    Exactly one source must be supplied: ``scenario_id``, an inline ``payload``,
    or a base/head pair (snapshot ids or inline payloads, as for ``/diff``).
    ``svg_markup`` optionally carries the cockpit's standalone SVG export; it is
    sanitized before embedding and replaced by a server-rendered summary card
    when absent or unusable. Resolution is performed by :meth:`source` so the
    API can answer ambiguous requests with ``400``.
    """

    scenario_id: str | None = Field(default=None, min_length=1, max_length=120)
    payload: str | None = Field(default=None, max_length=MAX_PAYLOAD_CHARS)
    format: RequestFormat = "auto"
    scenario_name: str = Field(default="custom-plan", min_length=1, max_length=120)
    svg_markup: str | None = Field(default=None, max_length=MAX_SVG_CHARS)

    def source(self) -> BriefSource:
        """Resolve the brief source or raise ``ValueError`` if ambiguous."""
        diff_fields = (
            self.base_snapshot_id,
            self.head_snapshot_id,
            self.base_payload,
            self.head_payload,
        )
        has_diff = any(value is not None for value in diff_fields)
        singles: list[BriefSource] = []
        if self.scenario_id is not None:
            singles.append("scenario")
        if self.payload is not None:
            singles.append("payload")
        if len(singles) + int(has_diff) != 1:
            raise ValueError(
                "supply exactly one of scenario_id, payload, "
                "or a base/head pair for a PR diff brief"
            )
        return self.mode() if has_diff else singles[0]


class BriefResponse(BaseModel):
    """A deterministic GitHub PR-ready Markdown security and FinOps brief."""

    filename: str
    title: str
    mode: BriefMode
    markdown: str
    blast_radius_score: int = Field(ge=0, le=100)
    monthly_cost_usd: float
    svg_source: SvgSource
    svg_markup: str
