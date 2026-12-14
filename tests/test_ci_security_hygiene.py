"""Supply-chain hygiene invariants for the CI workflow and Semgrep scope."""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
MAKEFILE = REPO_ROOT / "Makefile"
SEMGREPIGNORE = REPO_ROOT / ".semgrepignore"

PINNED_USES = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
ZIZMOR_CMD = "uvx zizmor .github/workflows/"
SEMGREP_CMD = "uvx semgrep scan --config p/python --config p/owasp-top-ten --error app/"


def _load_workflow() -> dict[str, Any]:
    data = yaml.safe_load(CI_WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _jobs() -> dict[str, dict[str, Any]]:
    jobs = _load_workflow()["jobs"]
    assert isinstance(jobs, dict) and jobs
    return jobs


def _all_steps() -> list[dict[str, Any]]:
    return [step for job in _jobs().values() for step in job["steps"]]


def _uses_steps() -> list[dict[str, Any]]:
    return [step for step in _all_steps() if "uses" in step]


def _run_commands() -> str:
    return "\n".join(str(step.get("run", "")) for step in _all_steps())


def _semgrepignore_entries() -> set[str]:
    lines = SEMGREPIGNORE.read_text(encoding="utf-8").splitlines()
    return {
        line.strip()
        for line in lines
        if line.strip() and not line.lstrip().startswith("#")
    }


def test_workflow_has_uses_steps() -> None:
    assert len(_uses_steps()) >= 2


@pytest.mark.parametrize("step", _uses_steps(), ids=lambda s: str(s["uses"]))
def test_every_action_is_pinned_to_full_commit_sha(step: dict[str, Any]) -> None:
    uses = str(step["uses"])
    assert PINNED_USES.fullmatch(uses), f"floating action ref: {uses}"


def test_raw_workflow_has_no_floating_refs() -> None:
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    for match in re.finditer(r"uses:\s*(\S+)", text):
        assert PINNED_USES.fullmatch(match.group(1)), match.group(1)


def test_every_checkout_disables_persisted_credentials() -> None:
    checkouts = [
        step
        for step in _uses_steps()
        if str(step["uses"]).startswith("actions/checkout@")
    ]
    assert len(checkouts) == len(_jobs())
    for step in checkouts:
        assert step.get("with", {}).get("persist-credentials") is False


def test_setup_uv_enables_cache() -> None:
    setups = [
        step
        for step in _uses_steps()
        if str(step["uses"]).startswith("astral-sh/setup-uv@")
    ]
    assert setups
    for step in setups:
        assert step.get("with", {}).get("enable-cache") is True


def test_permissions_are_read_only_at_workflow_and_job_level() -> None:
    assert _load_workflow()["permissions"] == {"contents": "read"}
    for name, job in _jobs().items():
        assert job.get("permissions") == {"contents": "read"}, name


@pytest.mark.parametrize("command", [ZIZMOR_CMD, SEMGREP_CMD])
def test_ci_and_makefile_share_security_gates(command: str) -> None:
    assert command in _run_commands()
    assert command in MAKEFILE.read_text(encoding="utf-8")


def test_semgrepignore_scopes_out_demo_fixtures() -> None:
    assert SEMGREPIGNORE.is_file()
    entries = _semgrepignore_entries()
    assert "app/engine/fixtures/" in entries
    assert {".venv/", ".git/", "tests/"} <= entries


def test_semgrepignore_does_not_exclude_application_source() -> None:
    entries = _semgrepignore_entries()
    assert not entries & {"app/", "app", "app/*", "*"}
