"""Unit tests for the Claude Code Dual-Harness guardrail runner."""

import json
from pathlib import Path

from scripts.claude_blast_guard import (
    check_zero_emoji_ui,
    evaluate_post_tool_event,
    evaluate_pre_tool_event,
)


def test_pre_tool_blocks_protected_file_edit() -> None:
    """Editing .claude/settings.json is blocked by default."""
    code, raw = evaluate_pre_tool_event(
        {
            "tool_name": "Edit",
            "tool_input": {"file_path": ".claude/settings.json"},
        }
    )
    assert code == 2
    payload = json.loads(raw)
    assert payload["status"] == "BLOCKED_BY_BLAST_GUARD"
    assert "governance_tampering_protected_file" in payload["violations"]


def test_pre_tool_blocks_terraform_apply() -> None:
    """Paid cloud provisioning commands are blocked."""
    code, raw = evaluate_pre_tool_event(
        {
            "tool_name": "Bash",
            "tool_input": {"command": "terraform apply -auto-approve"},
        }
    )
    assert code == 2
    assert "forbidden_paid_iac_apply" in json.loads(raw)["violations"]


def test_pre_tool_allows_safe_uv_test_command() -> None:
    """Standard uv pytest commands are permitted."""
    code, raw = evaluate_pre_tool_event(
        {
            "tool_name": "Bash",
            "tool_input": {"command": "uv run pytest -q"},
        }
    )
    assert code == 0
    assert json.loads(raw)["status"] == "ALLOWED"


def test_post_tool_redacts_secrets(tmp_path: Path) -> None:
    """PostToolUse audit logger redacts bearer tokens and AWS secrets."""
    audit_file = tmp_path / "audit.jsonl"
    code, _ = evaluate_post_tool_event(
        {
            "tool_name": "Bash",
            "tool_input": {"command": "echo Bearer secret.token.123"},
        },
        audit_log_path=audit_file,
    )
    assert code == 0
    logged = audit_file.read_text(encoding="utf-8")
    assert "[REDACTED]" in logged
    assert "secret.token.123" not in logged


def test_zero_emoji_ui_passes_on_scaffold() -> None:
    """Scaffold templates and static assets contain zero Unicode emojis."""
    ok, violations = check_zero_emoji_ui()
    assert ok is True
    assert violations == []
