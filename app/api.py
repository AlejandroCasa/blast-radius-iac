"""Versioned REST API for scenarios, analysis, simulation, snapshots, and diffs."""

from functools import lru_cache
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.responses import PlainTextResponse

from app.engine.analyzer import analyze_payload
from app.engine.brief import build_analysis_brief, build_diff_brief
from app.engine.catalog import catalog_metadata
from app.engine.diff import diff_analyses
from app.engine.hybrid import analyze_hybrid
from app.engine.rego_exporter import export_for_analysis, export_rego_bundle
from app.engine.scenarios import (
    SCENARIOS,
    UnknownScenarioError,
    analyze_scenario,
    get_scenario,
    list_scenarios,
    load_hybrid_sample,
    load_pr_sample,
)
from app.engine.whatif import (
    WhatIfError,
    list_whatif_toggles,
    run_whatif,
    whatif_catalog,
)
from app.schemas import (
    AnalysisResult,
    AnalyzeRequest,
    BlastRadiusImpact,
    BriefRequest,
    BriefResponse,
    CatalogMetadata,
    DemoScenarioSummary,
    DiffRequest,
    DiffResponse,
    DiffSample,
    HybridAnalyzeRequest,
    HybridSample,
    RegoBundle,
    RegoExportTarget,
    RegoModuleName,
    RequestFormat,
    SnapshotDetail,
    SnapshotSummary,
    WhatIfCatalog,
    WhatIfRequest,
    WhatIfResponse,
    WhatIfToggle,
)
from app.store import DEFAULT_LIST_LIMIT, SnapshotStore, get_snapshot_store

router = APIRouter(prefix="/api/v1", tags=["engine"])

Store = Annotated[SnapshotStore, Depends(get_snapshot_store)]
ScenarioScope = Annotated[
    str | None,
    Query(
        min_length=1,
        max_length=120,
        description="Limit the bundle to the risk flags of a built-in scenario.",
    ),
]


def _analyze_or_400(
    payload: str, request_format: RequestFormat, scenario_name: str
) -> AnalysisResult:
    try:
        return analyze_payload(payload, request_format, scenario_name)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc


def _snapshot_or_404(store: SnapshotStore, snapshot_id: str) -> SnapshotDetail:
    snapshot = store.get(snapshot_id)
    if snapshot is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"unknown snapshot '{snapshot_id}'",
        )
    return snapshot


def _scenario_or_404(scenario_id: str) -> AnalysisResult:
    try:
        return analyze_scenario(scenario_id)
    except UnknownScenarioError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"unknown scenario '{scenario_id}'",
        ) from exc


@router.get("/scenarios", response_model=list[DemoScenarioSummary])
def get_scenarios() -> list[DemoScenarioSummary]:
    """List built-in demo scenarios with live scores and costs."""
    return list_scenarios()


@router.get("/scenarios/{scenario_id}", response_model=AnalysisResult)
def get_scenario_analysis(scenario_id: str) -> AnalysisResult:
    """Full deterministic analysis of a built-in scenario."""
    return _scenario_or_404(scenario_id)


@router.post("/analyze", response_model=AnalysisResult)
def analyze(request: AnalyzeRequest) -> AnalysisResult:
    """Analyze Terraform plan JSON, HCL2, Kubernetes YAML, or a hybrid envelope."""
    return _analyze_or_400(request.payload, request.format, request.scenario_name)


@router.post("/analyze/hybrid", response_model=AnalysisResult)
def analyze_hybrid_stack(request: HybridAnalyzeRequest) -> AnalysisResult:
    """Cross-layer analysis linking Kubernetes workload identity to cloud IAM."""
    try:
        return analyze_hybrid(
            request.terraform_payload,
            request.kubernetes_payload,
            request.scenario_name,
            request.terraform_format,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc


@router.get("/hybrid/sample", response_model=HybridSample)
def get_hybrid_sample() -> HybridSample:
    """Built-in EKS IRSA stack for a 1-click cross-layer identity pivot view."""
    return load_hybrid_sample()


@router.post(
    "/scenarios/{scenario_id}/simulate/{node_id:path}",
    response_model=BlastRadiusImpact,
)
def simulate(scenario_id: str, node_id: str) -> BlastRadiusImpact:
    """Blast radius if ``node_id`` inside a built-in scenario is compromised."""
    result = _scenario_or_404(scenario_id)
    impact = result.blast_impacts.get(node_id)
    if impact is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"unknown node '{node_id}' in scenario '{scenario_id}'",
        )
    return impact


@router.get("/snapshots", response_model=list[SnapshotSummary])
def get_snapshots(
    store: Store,
    limit: Annotated[int, Query(ge=1, le=500)] = DEFAULT_LIST_LIMIT,
) -> list[SnapshotSummary]:
    """Most recent persisted snapshots first."""
    return store.list_recent(limit)


@router.post(
    "/snapshots",
    response_model=SnapshotDetail,
    status_code=status.HTTP_201_CREATED,
    responses={200: {"description": "Identical payload already stored"}},
)
def create_snapshot(
    request: AnalyzeRequest, store: Store, response: Response
) -> SnapshotDetail:
    """Analyze and persist a payload; ``200`` returns an existing duplicate."""
    result = _analyze_or_400(request.payload, request.format, request.scenario_name)
    snapshot, created = store.save(result, request.payload)
    if not created:
        response.status_code = status.HTTP_200_OK
    return snapshot


@router.get("/snapshots/{snapshot_id}", response_model=SnapshotDetail)
def get_snapshot(snapshot_id: str, store: Store) -> SnapshotDetail:
    """A persisted snapshot with its full analysis."""
    return _snapshot_or_404(store, snapshot_id)


def _diff_from_snapshots(request: DiffRequest, store: SnapshotStore) -> DiffResponse:
    base = _snapshot_or_404(store, str(request.base_snapshot_id))
    head = _snapshot_or_404(store, str(request.head_snapshot_id))
    return DiffResponse(
        base_snapshot_id=base.id,
        head_snapshot_id=head.id,
        base=base.result,
        head=head.result,
        diff=diff_analyses(base.result, head.result),
    )


def _diff_inline(request: DiffRequest) -> DiffResponse:
    base = _analyze_or_400(
        str(request.base_payload), request.base_format, request.base_name
    )
    head = _analyze_or_400(
        str(request.head_payload), request.head_format, request.head_name
    )
    return DiffResponse(
        base_snapshot_id=None,
        head_snapshot_id=None,
        base=base,
        head=head,
        diff=diff_analyses(base, head),
    )


@router.get("/diff/sample", response_model=DiffSample)
def get_diff_sample() -> DiffSample:
    """Built-in Before/After PR payload pair for a 1-click cockpit diff."""
    return load_pr_sample()


@router.get("/catalog/metadata", response_model=CatalogMetadata)
def get_catalog_metadata() -> CatalogMetadata:
    """Versions and entry counts of the scoring, pricing, and remediation catalogs."""
    return catalog_metadata()


def _rego_bundle(target: RegoExportTarget, scenario_id: str | None) -> RegoBundle:
    if scenario_id is None:
        return export_rego_bundle(target)
    return export_for_analysis(_scenario_or_404(scenario_id), target)


@router.get("/policies/rego", response_model=RegoBundle)
def get_rego_bundle(
    scenario_id: ScenarioScope = None, target: RegoExportTarget = "all"
) -> RegoBundle:
    """Deterministic Rego v1 Conftest policy bundle generated from the catalog."""
    return _rego_bundle(target, scenario_id)


@router.get(
    "/policies/rego/{filename}",
    response_class=PlainTextResponse,
    responses={
        200: {"content": {"text/plain": {}}, "description": "Rego v1 module"},
        404: {"description": "Module has no rules for the requested scope"},
    },
)
def get_rego_module(
    filename: RegoModuleName, scenario_id: ScenarioScope = None
) -> PlainTextResponse:
    """A single bundle module as ``text/plain``, ready to save as ``filename``."""
    for policy in _rego_bundle("all", scenario_id).files:
        if policy.filename == filename:
            return PlainTextResponse(policy.content)
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"module '{filename}' has no rules for this scope",
    )


@lru_cache(maxsize=len(SCENARIOS))
def _scenario_toggles(scenario_id: str) -> tuple[WhatIfToggle, ...]:
    """Per-toggle estimates for a built-in scenario (deterministic, cached)."""
    return tuple(list_whatif_toggles(analyze_scenario(scenario_id)))


def _bad_request(exc: ValueError) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


def _whatif_baseline(
    request: WhatIfRequest,
) -> tuple[AnalysisResult, list[WhatIfToggle] | None]:
    try:
        source = request.source()
    except ValueError as exc:
        raise _bad_request(exc) from exc
    if source == "scenario":
        scenario_id = str(request.scenario_id)
        baseline = _scenario_or_404(scenario_id)
        return baseline, [t.model_copy() for t in _scenario_toggles(scenario_id)]
    payload = str(request.payload)
    return _analyze_or_400(payload, request.format, request.scenario_name), None


@router.get("/scenarios/{scenario_id}/whatif", response_model=WhatIfCatalog)
def get_scenario_whatif(scenario_id: str) -> WhatIfCatalog:
    """Baseline summary and every What-If remediation toggle for a scenario."""
    baseline = _scenario_or_404(scenario_id)
    toggles = [toggle.model_copy() for toggle in _scenario_toggles(scenario_id)]
    return whatif_catalog(baseline, toggles)


@router.post("/whatif", response_model=WhatIfResponse)
def whatif(request: WhatIfRequest) -> WhatIfResponse:
    """Re-score a scenario or payload with remediation toggles switched on."""
    baseline, toggles = _whatif_baseline(request)
    try:
        return run_whatif(baseline, request.active_toggles, toggles)
    except WhatIfError as exc:
        raise _bad_request(exc) from exc


@router.post("/diff", response_model=DiffResponse)
def diff(request: DiffRequest, store: Store) -> DiffResponse:
    """Structural diff of two snapshots (by id) or two inline payloads."""
    try:
        mode = request.mode()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    if mode == "snapshots":
        return _diff_from_snapshots(request, store)
    return _diff_inline(request)


# --------------------------------------------------------------------------- #
# PR Security & FinOps Brief
# --------------------------------------------------------------------------- #


def _scenario_brief(scenario_id: str, svg_markup: str | None = None) -> BriefResponse:
    result = _scenario_or_404(scenario_id)
    return build_analysis_brief(result, get_scenario(scenario_id).name, svg_markup)


def _build_brief(request: BriefRequest, store: SnapshotStore) -> BriefResponse:
    try:
        source = request.source()
    except ValueError as exc:
        raise _bad_request(exc) from exc
    svg = request.svg_markup
    if source == "scenario":
        return _scenario_brief(str(request.scenario_id), svg)
    if source == "payload":
        payload = str(request.payload)
        result = _analyze_or_400(payload, request.format, request.scenario_name)
        return build_analysis_brief(result, svg_markup=svg)
    if source == "snapshots":
        return build_diff_brief(_diff_from_snapshots(request, store), svg_markup=svg)
    return build_diff_brief(_diff_inline(request), svg_markup=svg)


@router.post("/brief", response_model=BriefResponse)
def brief(request: BriefRequest, store: Store) -> BriefResponse:
    """GitHub PR-ready Markdown security and FinOps brief (analysis or PR diff)."""
    return _build_brief(request, store)


@router.post(
    "/brief/markdown",
    response_class=PlainTextResponse,
    responses={200: {"content": {"text/markdown": {}}, "description": "Brief"}},
)
def brief_markdown(request: BriefRequest, store: Store) -> PlainTextResponse:
    """The same brief as a ``text/markdown`` attachment, ready to save."""
    result = _build_brief(request, store)
    return PlainTextResponse(
        result.markdown,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{result.filename}"'},
    )


@router.get("/scenarios/{scenario_id}/brief", response_model=BriefResponse)
def get_scenario_brief(scenario_id: str) -> BriefResponse:
    """Quick PR brief export for a built-in scenario."""
    return _scenario_brief(scenario_id)
