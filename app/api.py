"""Versioned REST API for scenarios, ad-hoc analysis, and blast simulation."""

from fastapi import APIRouter, HTTPException, status

from app.engine.analyzer import analyze_payload
from app.engine.scenarios import UnknownScenarioError, analyze_scenario, list_scenarios
from app.schemas import (
    AnalysisResult,
    AnalyzeRequest,
    BlastRadiusImpact,
    DemoScenarioSummary,
)

router = APIRouter(prefix="/api/v1", tags=["engine"])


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
    """Analyze a user-supplied Terraform plan JSON or Kubernetes YAML payload."""
    try:
        return analyze_payload(request.payload, request.format, request.scenario_name)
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
