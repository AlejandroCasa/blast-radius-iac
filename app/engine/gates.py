"""Deterministic CI gate evaluation for ``blast-radius check``.

Gates are pure functions of an :class:`AnalysisResult` (and optional
:class:`GraphDiffResult`), so the same inputs always yield the same verdicts.
"""

from dataclasses import dataclass

from app.schemas import AnalysisResult, GraphDiffResult

GATE_MAX_BLAST_SCORE = "max-blast-score"
GATE_CRITICAL_PATH = "fail-on-critical-path"
GATE_MAX_FINOPS_DELTA = "max-finops-delta"


class GateConfigError(ValueError):
    """Raised when gate thresholds cannot be evaluated with the given inputs."""


@dataclass(frozen=True)
class GateThresholds:
    """User-configured CI gate thresholds (``None`` / ``False`` = disabled)."""

    max_blast_score: int | None = None
    fail_on_critical_path: bool = False
    max_finops_delta: float | None = None


@dataclass(frozen=True)
class GateOutcome:
    """The verdict of a single configured gate."""

    gate: str
    passed: bool
    detail: str


def _blast_gate(result: AnalysisResult, limit: int) -> GateOutcome:
    score = result.blast_radius_score
    passed = score <= limit
    operator = "<=" if passed else ">"
    return GateOutcome(
        GATE_MAX_BLAST_SCORE, passed, f"blast radius score {score} {operator} {limit}"
    )


def _critical_gate(result: AnalysisResult) -> GateOutcome:
    critical = [p.id for p in result.attack_paths if p.severity == "critical"]
    if not critical:
        return GateOutcome(GATE_CRITICAL_PATH, True, "no critical attack paths")
    detail = f"{len(critical)} critical attack path(s): {', '.join(critical)}"
    return GateOutcome(GATE_CRITICAL_PATH, False, detail)


def _finops_gate(diff: GraphDiffResult, limit: float) -> GateOutcome:
    delta = diff.finops_delta_usd
    passed = delta <= limit
    operator = "<=" if passed else ">"
    detail = f"monthly FinOps delta {delta:+.2f} USD {operator} {limit:.2f} USD"
    return GateOutcome(GATE_MAX_FINOPS_DELTA, passed, detail)


def evaluate_gates(
    result: AnalysisResult,
    diff: GraphDiffResult | None,
    thresholds: GateThresholds,
) -> list[GateOutcome]:
    """Evaluate every enabled gate in a fixed, documented order."""
    outcomes: list[GateOutcome] = []
    if thresholds.max_blast_score is not None:
        outcomes.append(_blast_gate(result, thresholds.max_blast_score))
    if thresholds.fail_on_critical_path:
        outcomes.append(_critical_gate(result))
    if thresholds.max_finops_delta is not None:
        if diff is None:
            raise GateConfigError("--max-finops-delta requires a --base baseline")
        outcomes.append(_finops_gate(diff, thresholds.max_finops_delta))
    return outcomes


def gates_passed(outcomes: list[GateOutcome]) -> bool:
    """Whether every evaluated gate passed (vacuously true with no gates)."""
    return all(outcome.passed for outcome in outcomes)
