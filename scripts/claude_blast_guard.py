"""CLI hook runner connecting Claude Code + ECC lifecycle events to BlastRadius-IaC."""

import json
import os
import re
import select
import subprocess
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

PROTECTED_PATHS: tuple[str, ...] = (
    ".claude/settings.json",
    ".claude/rules/",
    ".pre-commit-config.yaml",
    "AGENTS.md",
    "CLAUDE.md",
    "scripts/claude_blast_guard.py",
)

_EMOJI_PATTERN = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")

_REDACT_PATTERN = re.compile(
    r"(?i)(bearer\s+[a-z0-9._-]+|aws_secret_access_key=\S+|aiza[0-9a-z_-]{10,})"
)

CTO_BASH_GUARDRAILS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "git_forbidden_push_main",
        re.compile(r"\bgit\s+push\b[^\n;]*\b(?:main|master)\b", re.IGNORECASE),
    ),
    (
        "git_forbidden_force_push",
        re.compile(r"\bgit\s+push\b[^\n;]*(?:--force\b|-f\b)", re.IGNORECASE),
    ),
    (
        "git_bypass_hooks",
        re.compile(
            r"\bgit\s+(?:commit|push)\b[^\n;]*(?:--no-verify\b|-n\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "unmanaged_pip_install",
        re.compile(
            r"(?:^|[;&|]\s*)(?:pip|pip3)\s+install\b|\bpython(?:3)?\s+-m\s+pip\b",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive_rm_rf",
        re.compile(r"\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b", re.I),
    ),
    (
        "forbidden_paid_iac_apply",
        re.compile(r"\b(?:terraform|tofu)\s+apply\b|\bpulumi\s+up\b", re.IGNORECASE),
    ),
)

QUALITY_GATE_COMMANDS: tuple[tuple[str, list[str]], ...] = (
    ("ruff", ["uv", "run", "--no-sync", "ruff", "check", "."]),
    ("black", ["uv", "run", "--no-sync", "black", "--check", "."]),
    (
        "isort",
        ["uv", "run", "--no-sync", "isort", "--check-only", "--profile", "black", "."],
    ),
    (
        "mypy",
        ["uv", "run", "--no-sync", "mypy", "--strict", "app", "tests", "scripts"],
    ),
    (
        "bandit",
        ["uv", "run", "--no-sync", "bandit", "-c", "pyproject.toml", "-r", "app/"],
    ),
    (
        "xenon",
        [
            "uv",
            "run",
            "--no-sync",
            "xenon",
            "--max-absolute",
            "B",
            "--max-modules",
            "A",
            "--max-average",
            "A",
            "app/",
        ],
    ),
    (
        "pytest",
        [
            "uv",
            "run",
            "--no-sync",
            "pytest",
            "-q",
            "--cov=app",
            "--cov-fail-under=85",
        ],
    ),
)


def _normalize_path(raw_path: str) -> str:
    """Normalize Windows/POSIX file separators for deterministic matching."""
    return raw_path.replace("\\", "/").strip()


def _touches_protected_path(text: str) -> bool:
    """Return True if input references an immutable governance or guard file."""
    normalized = _normalize_path(text)
    return any(protected in normalized for protected in PROTECTED_PATHS)


def _is_guard_edit_allowed() -> bool:
    """Allow guardrail edits only with explicit governor override env var."""
    return os.environ.get("BLAST_ALLOW_GUARD_EDIT", "0") == "1"


def check_cto_guardrails(tool_name: str, tool_input: dict[str, Any]) -> list[str]:
    """Evaluate CTO Zero-Trust guardrails against Claude Code tool invocations."""
    violations: list[str] = []
    serialized = json.dumps(tool_input, sort_keys=True)
    if tool_name in {"Edit", "Write", "MultiEdit", "NotebookEdit"} and (
        not _is_guard_edit_allowed() and _touches_protected_path(serialized)
    ):
        violations.append("governance_tampering_protected_file")

    command_text = str(tool_input.get("command", ""))
    if command_text:
        for rule_code, pattern in CTO_BASH_GUARDRAILS:
            if pattern.search(command_text):
                violations.append(rule_code)
        if not _is_guard_edit_allowed() and _touches_protected_path(command_text):
            violations.append("governance_tampering_via_shell")
    return violations


def evaluate_pre_tool_event(payload: dict[str, Any]) -> tuple[int, str]:
    """Evaluate a Claude Code PreToolUse event against BlastRadius-IaC guardrails."""
    tool_name = str(payload.get("tool_name", "unknown_tool"))
    raw_input = payload.get("tool_input")
    tool_input: dict[str, Any] = raw_input if isinstance(raw_input, dict) else {}
    violations = check_cto_guardrails(tool_name, tool_input)
    if violations:
        report = {
            "status": "BLOCKED_BY_BLAST_GUARD",
            "tool_name": tool_name,
            "violations": violations,
        }
        return 2, json.dumps(report)
    return 0, json.dumps({"status": "ALLOWED", "tool_name": tool_name})


def evaluate_post_tool_event(
    payload: dict[str, Any],
    audit_log_path: Path | None = None,
) -> tuple[int, str]:
    """Append a redacted JSONL audit record for a Claude Code PostToolUse event."""
    target = audit_log_path or Path(".blast_claude_audit.jsonl")
    tool_name = str(payload.get("tool_name", "unknown_tool"))
    raw_input = payload.get("tool_input")
    tool_input: dict[str, Any] = raw_input if isinstance(raw_input, dict) else {}
    redacted_payload = _REDACT_PATTERN.sub(
        "[REDACTED]", json.dumps(tool_input, ensure_ascii=False)
    )
    entry = {"tool_name": f"post:{tool_name}", "arguments": redacted_payload}
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return 0, json.dumps({"status": "AUDITED", "tool_name": tool_name})


def _scan_file_emojis(file_path: Path) -> str | None:
    """Return a formatted violation string if a UI asset contains Unicode emojis."""
    matches = _EMOJI_PATTERN.findall(file_path.read_text(encoding="utf-8"))
    if not matches:
        return None
    unique_hits = sorted(set(matches))[:5]
    return f"forbidden_ui_emojis:{file_path.as_posix()}:{','.join(unique_hits)}"


def check_zero_emoji_ui(
    templates_dir: Path | None = None,
    static_dir: Path | None = None,
) -> tuple[bool, list[str]]:
    """Verify UI templates and static ES/CSS assets uphold the zero-emoji invariant."""
    roots = [
        templates_dir or Path("app/templates"),
        static_dir or Path("app/static"),
    ]
    files_to_scan: list[Path] = []
    for root in roots:
        if root.exists():
            files_to_scan.extend(
                p
                for p in sorted(root.rglob("*"))
                if p.is_file() and p.suffix.lower() in {".js", ".mjs", ".css", ".html"}
            )
    violations = [
        hit for path in files_to_scan if (hit := _scan_file_emojis(path)) is not None
    ]
    return len(violations) == 0, violations


def run_stop_gate(
    templates_dir: Path | None = None,
    static_dir: Path | None = None,
) -> tuple[int, str]:
    """Run zero-emoji UI check and all L2 CTO Quality Gates."""
    ui_ok, ui_violations = check_zero_emoji_ui(templates_dir, static_dir)
    if not ui_ok:
        return 2, f"[CTO Stop Gate Blocked: zero-emoji UI] {ui_violations}"

    for gate_name, cmd in QUALITY_GATE_COMMANDS:
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            return 2, f"[CTO Stop Gate Blocked: {gate_name} timed out after 120s]"
        if proc.returncode != 0:
            details = (proc.stdout + "\n" + proc.stderr).strip()
            return 2, f"[CTO Stop Gate Blocked: {gate_name} failed]\n{details}"

    return 0, json.dumps({"status": "ALL_GATES_PASSED", "zero_emoji_ui": True})


def _has_stdin_data() -> bool:
    """Return True if stdin has readable data without blocking on open pipes."""
    try:
        fd = sys.stdin.fileno()
    except (AttributeError, OSError, ValueError):
        return True
    try:
        ready, _, _ = select.select([fd], [], [], 0.25)
        return bool(ready)
    except (OSError, ValueError):
        return False


def _read_stdin_json() -> dict[str, Any]:
    """Read and parse JSON hook payload from stdin without hanging on open pipes."""
    if sys.stdin.isatty() or not _has_stdin_data():
        return {}
    raw = sys.stdin.read().strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def main(argv: list[str] | None = None) -> int:
    """Dispatch Claude Code hook event to the BlastRadius-IaC guard handler."""
    args = argv if argv is not None else sys.argv[1:]
    mode = args[0] if args else "pre-tool"

    if mode == "stop-gate":
        payload = _read_stdin_json()
        if payload.get("stop_hook_active"):
            sys.stdout.write(json.dumps({"status": "SKIPPED_REENTRANT_STOP"}) + "\n")
            return 0
        code, message = run_stop_gate()
    elif mode == "pre-tool":
        code, message = evaluate_pre_tool_event(_read_stdin_json())
    elif mode == "post-tool":
        code, message = evaluate_post_tool_event(_read_stdin_json())
    else:
        sys.stderr.write(f"Unknown mode: {mode}\n")
        return 2

    target_stream = sys.stderr if code != 0 else sys.stdout
    target_stream.write(f"{message}\n")
    return code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
