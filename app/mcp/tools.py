"""Deterministic, read-only MCP tools over the BlastRadius-IaC engine.

Every tool validates its ``arguments`` against a strict Pydantic v2 model (whose
JSON Schema is advertised as the tool ``inputSchema``), reuses the exact same
engine entrypoints as the REST API and CLI, and returns a Pydantic contract
(``AnalysisResult``, ``BlastRadiusImpact``, ``DiffResponse``, ``RegoBundle``).

Nothing here writes to disk, mutates the snapshot store, or touches the network.
"""

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from app.config import get_settings
from app.engine.analyzer import analyze_payload
from app.engine.diff import diff_analyses
from app.engine.rego_exporter import export_for_analysis, export_rego_bundle
from app.engine.scenarios import (
    SCENARIO_INDEX,
    UnknownScenarioError,
    analyze_scenario,
)
from app.schemas import (
    MAX_PAYLOAD_CHARS,
    AnalysisResult,
    BlastRadiusImpact,
    DiffRequest,
    DiffResponse,
    RegoBundle,
    RegoExportTarget,
    RequestFormat,
    SnapshotDetail,
)
from app.store import SnapshotStore

JsonObject = dict[str, Any]
StoreProvider = Callable[[], SnapshotStore | None]

DEFAULT_SCENARIO_NAME = "mcp-analysis"
SCENARIO_IDS: tuple[str, ...] = tuple(SCENARIO_INDEX)
READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
MAX_ERROR_DETAILS = 5


class ToolError(ValueError):
    """A domain failure reported to the client as an ``isError`` tool result."""


class InvalidToolArgumentsError(Exception):
    """Tool arguments failed schema validation (JSON-RPC ``-32602``)."""


@dataclass(frozen=True)
class ToolContext:
    """Read-only collaborators available to tool handlers."""

    store_provider: StoreProvider


def no_store() -> SnapshotStore | None:
    """Store provider for servers without snapshot access."""
    return None


def readonly_store_provider(db_path: str | None = None) -> StoreProvider:
    """Provide the snapshot store only when its database file already exists.

    The MCP surface is read-only, so it never creates the database or schema;
    ``db_path`` defaults to ``Settings.db_path`` resolved at call time.
    """

    def provide() -> SnapshotStore | None:
        path = Path(db_path or get_settings().db_path)
        return SnapshotStore(path) if path.is_file() else None

    return provide


# --------------------------------------------------------------------------- #
# Input contracts
# --------------------------------------------------------------------------- #


class _StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceInput(_StrictInput):
    """A built-in scenario id or an inline IaC payload."""

    scenario_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=120,
        description=f"Built-in scenario id: {', '.join(SCENARIO_IDS)}.",
    )
    payload: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_PAYLOAD_CHARS,
        description=(
            "Inline IaC: Terraform plan JSON (terraform show -json), Terraform "
            "HCL2, Kubernetes YAML, or a hybrid JSON envelope."
        ),
    )
    format: RequestFormat = Field(
        default="auto", description="Payload format ('auto' detects it)."
    )
    scenario_name: str = Field(
        default=DEFAULT_SCENARIO_NAME,
        min_length=1,
        max_length=120,
        description="Label for an inline payload analysis.",
    )


class AnalyzeIacInput(SourceInput):
    """Exactly one of ``payload`` or ``scenario_id``."""

    @model_validator(mode="after")
    def _exactly_one_source(self) -> Self:
        if (self.payload is None) == (self.scenario_id is None):
            raise ValueError("supply exactly one of payload or scenario_id")
        return self


class SimulateCompromiseInput(AnalyzeIacInput):
    """A node to compromise inside a scenario or inline payload."""

    node_id: str = Field(
        min_length=1,
        max_length=512,
        description="Graph node id to treat as compromised (e.g. aws_iam_role.x).",
    )


class ExportRegoInput(SourceInput):
    """Optional scope (scenario or payload) for a Conftest Rego bundle."""

    target: RegoExportTarget = Field(
        default="all", description="Policy target: all, terraform, or kubernetes."
    )

    @model_validator(mode="after")
    def _at_most_one_source(self) -> Self:
        if self.payload is not None and self.scenario_id is not None:
            raise ValueError("supply at most one of payload or scenario_id")
        return self


class DiffPlansInput(DiffRequest):
    """Two inline payloads, or two persisted snapshot ids (read-only)."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def _single_mode(self) -> Self:
        self.mode()
        return self


# --------------------------------------------------------------------------- #
# Handlers
# --------------------------------------------------------------------------- #


def _scenario(scenario_id: str) -> AnalysisResult:
    try:
        return analyze_scenario(scenario_id)
    except UnknownScenarioError as exc:
        known = ", ".join(SCENARIO_IDS)
        raise ToolError(f"unknown scenario '{scenario_id}' (known: {known})") from exc


def _analysis(args: SourceInput) -> AnalysisResult:
    if args.scenario_id is not None:
        return _scenario(args.scenario_id)
    return analyze_payload(str(args.payload), args.format, args.scenario_name)


def analyze_iac(args: AnalyzeIacInput, _: ToolContext) -> AnalysisResult:
    """Full deterministic analysis of a scenario or inline payload."""
    return _analysis(args)


def simulate_compromise(
    args: SimulateCompromiseInput, _: ToolContext
) -> BlastRadiusImpact:
    """Blast radius if ``node_id`` is compromised."""
    result = _analysis(args)
    impact = result.blast_impacts.get(args.node_id)
    if impact is None:
        raise ToolError(
            f"unknown node '{args.node_id}' in analysis '{result.scenario_name}'"
        )
    return impact


def _snapshot(store: SnapshotStore, snapshot_id: str) -> SnapshotDetail:
    snapshot = store.get(snapshot_id)
    if snapshot is None:
        raise ToolError(f"unknown snapshot '{snapshot_id}'")
    return snapshot


def _diff_snapshots(args: DiffPlansInput, context: ToolContext) -> DiffResponse:
    store = context.store_provider()
    if store is None:
        raise ToolError("snapshot store is not configured; diff inline payloads")
    base = _snapshot(store, str(args.base_snapshot_id))
    head = _snapshot(store, str(args.head_snapshot_id))
    return DiffResponse(
        base_snapshot_id=base.id,
        head_snapshot_id=head.id,
        base=base.result,
        head=head.result,
        diff=diff_analyses(base.result, head.result),
    )


def diff_plans(args: DiffPlansInput, context: ToolContext) -> DiffResponse:
    """Structural diff of two payloads or two persisted snapshots."""
    if args.mode() == "snapshots":
        return _diff_snapshots(args, context)
    base = analyze_payload(str(args.base_payload), args.base_format, args.base_name)
    head = analyze_payload(str(args.head_payload), args.head_format, args.head_name)
    return DiffResponse(
        base_snapshot_id=None,
        head_snapshot_id=None,
        base=base,
        head=head,
        diff=diff_analyses(base, head),
    )


def export_rego(args: ExportRegoInput, _: ToolContext) -> RegoBundle:
    """Conftest Rego bundle for the whole catalog or one analysis' risk flags."""
    if args.scenario_id is None and args.payload is None:
        return export_rego_bundle(args.target)
    return export_for_analysis(_analysis(args), args.target)


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #


def describe_validation_error(exc: ValidationError) -> str:
    """Compact, input-free summary of a validation error (never echoes payloads)."""
    details = [
        f"{'.'.join(str(part) for part in error['loc']) or 'arguments'}: "
        f"{error['msg']}"
        for error in exc.errors(include_input=False)[:MAX_ERROR_DETAILS]
    ]
    return "; ".join(details)


@dataclass(frozen=True)
class Tool[InputT: BaseModel]:
    """A read-only MCP tool bound to an input contract and an engine handler."""

    name: str
    title: str
    description: str
    input_model: type[InputT]
    output_model: type[BaseModel]
    handler: Callable[[InputT, ToolContext], BaseModel]

    def call(self, arguments: JsonObject, context: ToolContext) -> BaseModel:
        """Validate ``arguments`` then run the handler.

        Raises ``InvalidToolArgumentsError`` for schema violations; domain
        failures surface as ``ValueError`` (including ``ToolError``).
        """
        try:
            args = self.input_model.model_validate(arguments)
        except ValidationError as exc:
            raise InvalidToolArgumentsError(
                f"invalid arguments for tool '{self.name}': "
                f"{describe_validation_error(exc)}"
            ) from exc
        return self.handler(args, context)

    def descriptor(self) -> JsonObject:
        """The ``tools/list`` entry for this tool."""
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.input_model.model_json_schema(),
            "outputSchema": self.output_model.model_json_schema(mode="serialization"),
            "annotations": {"title": self.title, **READ_ONLY_ANNOTATIONS},
        }


TOOLS: tuple[Tool[Any], ...] = (
    Tool(
        name="analyze_iac",
        title="Analyze IaC blast radius",
        description=(
            "Deterministic offline analysis of Terraform plan JSON, Terraform HCL2, "
            "Kubernetes YAML, or a hybrid envelope (or a built-in scenario): "
            "resource graph, attack paths with remediations, per-node blast "
            "radius, overall blast score, and FinOps summary. Supply exactly one "
            "of payload or scenario_id."
        ),
        input_model=AnalyzeIacInput,
        output_model=AnalysisResult,
        handler=analyze_iac,
    ),
    Tool(
        name="simulate_compromise",
        title="Simulate node compromise",
        description=(
            "Blast radius if a single graph node is compromised: every reachable "
            "node, depth, weighted 0-100 score, and critical assets reached. "
            "Supply node_id plus exactly one of scenario_id or payload."
        ),
        input_model=SimulateCompromiseInput,
        output_model=BlastRadiusImpact,
        handler=simulate_compromise,
    ),
    Tool(
        name="diff_plans",
        title="Diff two IaC plans",
        description=(
            "Structural security and FinOps diff between a base and head plan: "
            "added/removed/changed nodes and edges, new/resolved attack paths, "
            "blast-score and monthly-cost deltas. Supply base_payload + "
            "head_payload, or base_snapshot_id + head_snapshot_id (read-only)."
        ),
        input_model=DiffPlansInput,
        output_model=DiffResponse,
        handler=diff_plans,
    ),
    Tool(
        name="export_rego",
        title="Export Conftest Rego policies",
        description=(
            "Deterministic OPA/Rego v1 Conftest policy bundle generated from the "
            "remediation catalog, optionally scoped to the risk flags of a "
            "built-in scenario or an inline payload."
        ),
        input_model=ExportRegoInput,
        output_model=RegoBundle,
        handler=export_rego,
    ),
)

# Store errors (e.g. a non-SQLite file at db_path) are domain failures, too.
DOMAIN_ERRORS: tuple[type[Exception], ...] = (ValueError, sqlite3.Error)
