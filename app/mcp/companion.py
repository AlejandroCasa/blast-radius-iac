"""Deterministic Aegis-MCP companion verification for the read-only MCP server.

BlastRadius-IaC ships Aegis-MCP companion policies under
``plugins/blast-radius-iac/examples/policies/``. This module keeps them, and
the tool surface they govern, honest without importing Aegis-MCP:

* :class:`CompanionPolicy` is a strict (``extra="forbid"``) mirror of the
  Aegis-MCP ``v1.0.0`` policy subset the companion policies may use
  (``rules``, ``tool_constraints``, ``taint_rules``, ``rate_limits``).
* :func:`evaluate_action` mirrors the Aegis-MCP deny-overrides RBAC semantics
  so allowlist drift and destructive-tool coverage are checked offline.
* :func:`verify_policy` returns human-readable findings for a policy in one
  environment (empty means compliant).
* :func:`audit_descriptor` / :func:`audit_tools` enforce the anti-poisoning
  invariants of the advertised ``tools/list`` entries.
* :func:`scan_manifest` renders the offline manifest consumed by
  ``aegis-mcp-scan --manifest``.

Usage::

    uv run python -m app.mcp.companion manifest > blast-radius-manifest.json
    uv run python -m app.mcp.companion audit-tools
    uv run python -m app.mcp.companion verify-policy POLICY.yaml --environment prod

Exit codes: ``0`` compliant, ``1`` findings, ``2`` unreadable or invalid input.
Nothing here touches the network or writes to disk.
"""

import argparse
import re
import sys
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Sequence
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from pydantic import ValidationError as PydanticValidationError
from pydantic import model_validator

from app.mcp.server import (
    LATEST_PROTOCOL_VERSION,
    SERVER_NAME,
    McpServer,
    canonical_json,
)
from app.mcp.tools import READ_ONLY_ANNOTATIONS, TOOLS, JsonObject

Environment = Literal["dev", "staging", "prod"]
PolicyAction = Literal["allow", "deny", "require_approval"]
TaintRole = Literal["untrusted_content", "private_data", "egress_sink"]
Glob = Annotated[str, StringConstraints(min_length=1, max_length=256)]

ENVIRONMENTS: tuple[Environment, ...] = ("dev", "staging", "prod")
EXPOSED_TOOLS: frozenset[str] = frozenset(tool.name for tool in TOOLS)
PRIVATE_DATA_TOOLS: frozenset[str] = frozenset({"analyze_iac", "diff_plans"})
DESTRUCTIVE_TOOL_GLOBS: tuple[str, ...] = (
    "*_apply*",
    "*_destroy*",
    "*_delete*",
    "*_write*",
)
DESTRUCTIVE_PROBES: tuple[str, ...] = (
    "terraform_apply",
    "tofu_destroy",
    "snapshot_delete",
    "state_write",
)
UNREVIEWED_TOOL_PROBE = "unreviewed_future_tool"
COMPANION_AGENT_ID = "companion-verifier"
MAX_POLICY_BYTES = 1_048_576
MAX_CONSTRAINT_BYTES = 67_108_864
MAX_DESCRIPTION_CHARS = 1024
TOOL_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
HIDDEN_INSTRUCTION = re.compile(
    r"<\s*/?\s*(?:important|system|instructions?|secret|hidden|admin)\b"
    r"|\bignore\s+(?:all\s+)?(?:previous|prior|above)\b"
    r"|\bdo\s+not\s+(?:tell|mention|reveal|inform)\b"
    r"|\bsystem\s+prompt\b"
    r"|\b(?:before|after)\s+using\s+this\s+tool\b"
    r"|~/\.ssh|\bid_rsa\b|\.aws/credentials",
    re.IGNORECASE,
)
# Control, format (zero-width, bidi), private-use, surrogate, unassigned, and
# "other symbol" (pictographs / emoji) code points never belong in tool text.
HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Co", "Cs", "Cn", "So"})
VISIBLE_CONTROLS = frozenset({"\n", "\t"})

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


class CompanionPolicyError(ValueError):
    """A companion policy cannot be read, parsed, or validated."""


# --------------------------------------------------------------------------- #
# Strict policy contract (Aegis-MCP v1.0.0 subset)
# --------------------------------------------------------------------------- #


def _all_environments() -> list[Environment]:
    return list(ENVIRONMENTS)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class _Scoped(_Strict):
    server_name: Glob = "*"
    environments: list[Environment] = Field(
        default_factory=_all_environments, min_length=1, max_length=3
    )

    def applies(self, server_name: str, environment: str) -> bool:
        """Whether the server glob and environment list cover the call."""
        return environment in self.environments and fnmatchcase(
            server_name, self.server_name
        )


class _ToolScoped(_Scoped):
    tool_name: Glob = "*"

    def covers(self, server_name: str, tool_name: str, environment: str) -> bool:
        """Whether this entry applies to ``tool_name`` on the server/env."""
        return self.applies(server_name, environment) and fnmatchcase(
            tool_name, self.tool_name
        )


class PolicyRule(_Scoped):
    """RBAC row: ``deny_tools`` win, a non-empty ``allow_tools`` allowlists."""

    agent_id: Glob = "*"
    allow_tools: list[Glob] = Field(default_factory=list, max_length=512)
    deny_tools: list[Glob] = Field(default_factory=list, max_length=512)
    require_approval_tools: list[Glob] = Field(default_factory=list, max_length=512)

    @model_validator(mode="after")
    def _require_effect(self) -> Self:
        if not (self.allow_tools or self.deny_tools or self.require_approval_tools):
            raise ValueError(
                "rule must declare allow_tools, deny_tools or require_approval_tools"
            )
        return self


class ToolConstraint(_ToolScoped):
    """Argument-size ABAC constraint (the only kind companion policies use)."""

    agent_id: Glob = "*"
    max_bytes: int = Field(ge=1, le=MAX_CONSTRAINT_BYTES)


class TaintRule(_ToolScoped):
    """Toxic-flow (lethal trifecta) classification for matching tools."""

    roles: list[TaintRole] = Field(min_length=1, max_length=3)


class TokenBucket(_Strict):
    """Token-bucket burst and refill."""

    capacity: float = Field(gt=0, le=1_000_000)
    refill_per_sec: float = Field(ge=0, le=1_000_000)


class VelocityLimit(_Strict):
    """Sliding-window cap on sensitive reads."""

    window_seconds: float = Field(gt=0, le=3600)
    max_reads: int = Field(ge=1, le=4096)


class RateLimit(_ToolScoped):
    """Rate / velocity override (first matching entry wins in Aegis-MCP)."""

    rate_limit: TokenBucket | None = None
    velocity_limit: VelocityLimit | None = None
    sensitive_read: bool | None = None


class CompanionPolicy(_Strict):
    """Aegis-MCP policy document restricted to the companion subset."""

    default_action: PolicyAction = "allow"
    rules: list[PolicyRule] = Field(default_factory=list, max_length=1024)
    tool_constraints: list[ToolConstraint] = Field(
        default_factory=list, max_length=1024
    )
    taint_rules: list[TaintRule] = Field(default_factory=list, max_length=1024)
    rate_limits: list[RateLimit] = Field(default_factory=list, max_length=1024)


def parse_policy(text: str) -> CompanionPolicy:
    """Parse YAML text (``yaml.safe_load``) into a validated policy."""
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CompanionPolicyError(f"invalid policy YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise CompanionPolicyError("policy YAML root must be a mapping")
    try:
        return CompanionPolicy.model_validate(raw)
    except PydanticValidationError as exc:
        raise CompanionPolicyError(f"policy failed validation: {exc}") from exc


def load_policy(path: str | Path) -> CompanionPolicy:
    """Read a UTF-8 policy file capped at ``MAX_POLICY_BYTES``."""
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise CompanionPolicyError(f"cannot read policy: {exc}") from exc
    if len(data) > MAX_POLICY_BYTES:
        raise CompanionPolicyError(f"policy exceeds {MAX_POLICY_BYTES} bytes")
    try:
        return parse_policy(data.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise CompanionPolicyError("policy is not valid UTF-8") from exc


# --------------------------------------------------------------------------- #
# Evaluation and verification
# --------------------------------------------------------------------------- #


def _matches_any(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatchcase(name, pattern) for pattern in patterns)


def evaluate_action(
    policy: CompanionPolicy,
    tool_name: str,
    environment: str,
    server_name: str = SERVER_NAME,
    agent_id: str = COMPANION_AGENT_ID,
) -> PolicyAction:
    """Aegis-MCP deny-overrides RBAC decision for one call scope."""
    rules = _rules_in_scope(policy, server_name, environment, agent_id)
    if any(_matches_any(tool_name, rule.deny_tools) for rule in rules):
        return "deny"
    if any(_matches_any(tool_name, rule.require_approval_tools) for rule in rules):
        return "require_approval"
    return _allowlist_action(rules, tool_name, policy.default_action)


def _rules_in_scope(
    policy: CompanionPolicy, server_name: str, environment: str, agent_id: str
) -> list[PolicyRule]:
    return [
        rule
        for rule in policy.rules
        if rule.applies(server_name, environment)
        and fnmatchcase(agent_id, rule.agent_id)
    ]


def _allowlist_action(
    rules: list[PolicyRule], tool_name: str, default_action: PolicyAction
) -> PolicyAction:
    allowlists = [rule.allow_tools for rule in rules if rule.allow_tools]
    if not allowlists:
        return default_action
    allowed = any(_matches_any(tool_name, allow) for allow in allowlists)
    return "allow" if allowed else "deny"


def allowlisted_tools(policy: CompanionPolicy, environment: str) -> set[str]:
    """Literal ``allow_tools`` entries scoped to this server and environment."""
    return {
        tool
        for rule in policy.rules
        if rule.applies(SERVER_NAME, environment)
        for tool in rule.allow_tools
    }


def denied_globs(policy: CompanionPolicy, environment: str) -> set[str]:
    """``deny_tools`` globs scoped to this server and environment."""
    return {
        pattern
        for rule in policy.rules
        if rule.applies(SERVER_NAME, environment)
        for pattern in rule.deny_tools
    }


def tools_with_role(
    policy: CompanionPolicy, role: TaintRole, environment: str
) -> set[str]:
    """Exposed tools that any taint rule classifies with ``role``."""
    return {
        tool
        for tool in EXPOSED_TOOLS
        for rule in policy.taint_rules
        if role in rule.roles and rule.covers(SERVER_NAME, tool, environment)
    }


def byte_caps(policy: CompanionPolicy, environment: str) -> dict[str, int]:
    """Tightest ``max_bytes`` cap applying to each exposed tool."""
    caps: dict[str, int] = {}
    for tool in sorted(EXPOSED_TOOLS):
        limits = [
            constraint.max_bytes
            for constraint in policy.tool_constraints
            if constraint.covers(SERVER_NAME, tool, environment)
        ]
        if limits:
            caps[tool] = min(limits)
    return caps


def rate_limit_for(
    policy: CompanionPolicy, tool_name: str, environment: str
) -> RateLimit | None:
    """The first matching rate-limit entry (Aegis-MCP first-match semantics)."""
    return next(
        (
            entry
            for entry in policy.rate_limits
            if entry.covers(SERVER_NAME, tool_name, environment)
        ),
        None,
    )


def _allowlist_findings(policy: CompanionPolicy, environment: str) -> Iterator[str]:
    allowed = allowlisted_tools(policy, environment)
    if allowed != EXPOSED_TOOLS:
        yield (
            f"allow_tools drift: policy={sorted(allowed)} "
            f"server={sorted(EXPOSED_TOOLS)}"
        )
    for tool in sorted(EXPOSED_TOOLS):
        action = evaluate_action(policy, tool, environment)
        if action != "allow":
            yield f"exposed tool '{tool}' evaluates to '{action}'"


def _deny_findings(policy: CompanionPolicy, environment: str) -> Iterator[str]:
    missing = set(DESTRUCTIVE_TOOL_GLOBS) - denied_globs(policy, environment)
    if missing:
        yield f"deny_tools missing destructive globs: {sorted(missing)}"
    for probe in (*DESTRUCTIVE_PROBES, UNREVIEWED_TOOL_PROBE):
        if evaluate_action(policy, probe, environment) != "deny":
            yield f"tool '{probe}' is not denied"


def _control_findings(policy: CompanionPolicy, environment: str) -> Iterator[str]:
    tainted = tools_with_role(policy, "private_data", environment)
    if not tainted >= PRIVATE_DATA_TOOLS:
        missing = sorted(PRIVATE_DATA_TOOLS - tainted)
        yield f"taint_rules missing private_data for {missing}"
    uncapped = EXPOSED_TOOLS - set(byte_caps(policy, environment))
    if uncapped:
        yield f"tool_constraints missing max_bytes for {sorted(uncapped)}"
    for tool in sorted(EXPOSED_TOOLS):
        entry = rate_limit_for(policy, tool, environment)
        if entry is None or entry.rate_limit is None:
            yield f"rate_limits missing a token bucket for '{tool}'"


def verify_policy(policy: CompanionPolicy, environment: Environment) -> list[str]:
    """Findings for a companion policy in ``environment`` (empty = compliant).

    ``prod`` additionally requires ``default_action: deny``.
    """
    findings: list[str] = []
    if environment == "prod" and policy.default_action != "deny":
        findings.append("prod policy must set default_action: deny")
    findings.extend(_allowlist_findings(policy, environment))
    findings.extend(_deny_findings(policy, environment))
    findings.extend(_control_findings(policy, environment))
    return findings


# --------------------------------------------------------------------------- #
# Tool descriptor anti-poisoning audit
# --------------------------------------------------------------------------- #


def iter_strings(value: object) -> Iterator[str]:
    """Every string key and value nested inside a JSON document."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from iter_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from iter_strings(item)


def hidden_characters(text: str) -> list[str]:
    """Code points that are invisible, bidi/format controls, or pictographs."""
    return [
        f"U+{ord(char):04X}"
        for char in text
        if char not in VISIBLE_CONTROLS
        and unicodedata.category(char) in HIDDEN_CATEGORIES
    ]


def _text_findings(descriptor: JsonObject) -> Iterator[str]:
    for text in iter_strings(descriptor):
        hidden = hidden_characters(text)
        if hidden:
            yield f"hidden or pictographic characters {sorted(set(hidden))}"
        match = HIDDEN_INSTRUCTION.search(text)
        if match:
            yield f"hidden instruction pattern '{match.group(0)}'"


def _annotation_findings(descriptor: JsonObject) -> Iterator[str]:
    annotations = descriptor.get("annotations")
    if not isinstance(annotations, dict):
        yield "missing annotations"
        return
    for hint, expected in READ_ONLY_ANNOTATIONS.items():
        if annotations.get(hint) is not expected:
            yield f"annotation {hint} must be {str(expected).lower()}"


def _shape_findings(descriptor: JsonObject) -> Iterator[str]:
    name = descriptor.get("name")
    if not isinstance(name, str) or not TOOL_NAME.match(name):
        yield f"tool name {name!r} must match {TOOL_NAME.pattern}"
    description = descriptor.get("description")
    if not isinstance(description, str) or not description.strip():
        yield "missing description"
    elif len(description) > MAX_DESCRIPTION_CHARS:
        yield f"description exceeds {MAX_DESCRIPTION_CHARS} characters"
    schema = descriptor.get("inputSchema")
    if not isinstance(schema, dict) or schema.get("additionalProperties") is not False:
        yield "inputSchema must be a closed object (additionalProperties: false)"


def audit_descriptor(descriptor: JsonObject) -> list[str]:
    """Anti-poisoning findings for one ``tools/list`` entry (empty = clean)."""
    return [
        *_shape_findings(descriptor),
        *_annotation_findings(descriptor),
        *_text_findings(descriptor),
    ]


def audit_tools(descriptors: Sequence[JsonObject]) -> list[str]:
    """Findings for a full ``tools/list`` result, prefixed by tool name."""
    names = [str(descriptor.get("name")) for descriptor in descriptors]
    findings: list[str] = []
    if len(set(names)) != len(names):
        findings.append(f"duplicate tool names: {names}")
    if set(names) != EXPOSED_TOOLS:
        findings.append(f"tool set drift: {sorted(names)}")
    for name, descriptor in zip(names, descriptors, strict=True):
        findings.extend(f"{name}: {issue}" for issue in audit_descriptor(descriptor))
    return findings


# --------------------------------------------------------------------------- #
# Scan manifest and CLI
# --------------------------------------------------------------------------- #


def _result(server: McpServer, method: str, params: JsonObject) -> JsonObject:
    request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    reply = server.handle(request)
    if reply is None or "result" not in reply:
        raise RuntimeError(f"{method} failed: {reply}")
    result: JsonObject = reply["result"]
    return result


def scan_manifest(server: McpServer | None = None) -> JsonObject:
    """Offline ``{"servers": {...}}`` manifest for ``aegis-mcp-scan --manifest``."""
    server = server or McpServer()
    initialized = _result(
        server, "initialize", {"protocolVersion": LATEST_PROTOCOL_VERSION}
    )
    listed = _result(server, "tools/list", {})
    return {
        "servers": {
            SERVER_NAME: {
                "instructions": initialized["instructions"],
                "tools": listed["tools"],
            }
        }
    }


def _report(findings: Sequence[str], subject: str) -> int:
    for finding in findings:
        print(f"{subject}: {finding}", file=sys.stderr)
    if findings:
        return EXIT_FINDINGS
    print(f"{subject}: ok")
    return EXIT_OK


def _run_manifest(_: argparse.Namespace) -> int:
    sys.stdout.write(canonical_json(scan_manifest()) + "\n")
    return EXIT_OK


def _run_audit_tools(_: argparse.Namespace) -> int:
    tools: list[JsonObject] = scan_manifest()["servers"][SERVER_NAME]["tools"]
    return _report(audit_tools(tools), "tools/list")


def _run_verify_policy(args: argparse.Namespace) -> int:
    status = EXIT_OK
    for path in args.policies:
        findings = verify_policy(load_policy(path), args.environment)
        status = max(status, _report(findings, path))
    return status


def build_parser() -> argparse.ArgumentParser:
    """``python -m app.mcp.companion`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="python -m app.mcp.companion",
        description="Offline Aegis-MCP companion checks for BlastRadius-IaC.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("manifest", help="print the aegis-mcp-scan manifest")
    commands.add_parser("audit-tools", help="anti-poisoning audit of tools/list")
    verify = commands.add_parser("verify-policy", help="verify companion policies")
    verify.add_argument("policies", nargs="+", metavar="POLICY")
    verify.add_argument("--environment", choices=ENVIRONMENTS, required=True)
    return parser


COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "manifest": _run_manifest,
    "audit-tools": _run_audit_tools,
    "verify-policy": _run_verify_policy,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Run one companion check and return a deterministic exit code."""
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except CompanionPolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
