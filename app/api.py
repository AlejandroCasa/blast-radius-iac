"""Versioned REST API for scenarios, analysis, simulation, snapshots, and diffs."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status

from app.engine.analyzer import analyze_payload
from app.engine.diff import diff_analyses
from app.engine.hybrid import analyze_hybrid
from app.engine.scenarios import (
    UnknownScenarioError,
    analyze_scenario,
    list_scenarios,
    load_pr_sample,
)
from app.schemas import (
    AnalysisResult,
    AnalyzeRequest,
    BlastRadiusImpact,
    DemoScenarioSummary,
    DiffRequest,
    DiffResponse,
    DiffSample,
    HybridAnalyzeRequest,
    RequestFormat,
    SnapshotDetail,
    SnapshotSummary,
)
from app.store import DEFAULT_LIST_LIMIT, SnapshotStore, get_snapshot_store

router = APIRouter(prefix="/api/v1", tags=["engine"])

Store = Annotated[SnapshotStore, Depends(get_snapshot_store)]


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
