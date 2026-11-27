# CLAUDE.md — Autonomous Execution Manifest (Claude Code + `affaan-m/ECC`)

This repository operates under a **Dual-Harness Agentic Architecture**:
- **Governor & Principal Architect**: **Google Antigravity** (manages Obsidian ADRs, architecture specifications, `BACKLOG.md`, and hardened guardrails).
- **Tactical Autonomous Engine**: **Claude Code + Everything Claude Code (`affaan-m/ECC`)** (executes TDD loops, subagent delegation, and feature implementation inside deterministic BlastRadius-IaC guardrails).

---

## 1. Using Full `affaan-m/ECC` Power Safely
All `affaan-m/ECC` subagents (`planner`, `architect`, `tdd-guide`, `security-reviewer`, `code-reviewer`, `build-error-resolver`) and on-demand skills are enabled:
- Always follow `.claude/rules/00-cto-blast-override.md` when executing shell commands.
- Use `uv run ...` exclusively for Python execution (`package = false` mode).
- Maintain **>= 85% branch test coverage** and **Rank A/B cyclomatic complexity** enforced via `xenon`.
- Keep all HTML templates (`app/templates/`) and native ES Modules (`app/static/js/`) free of Unicode emojis and clean of inline monolithic scripts.

## 2. Mandatory Quality Gates (Enforced Automatically by the `Stop` Hook)
Before Claude Code can finish any turn (`Stop` lifecycle hook), `scripts/claude_blast_guard.py stop-gate` automatically verifies:
1. **Zero-Emoji UI Invariant**: Zero Unicode emojis in `app/templates/**` and `app/static/**`.
2. **Formatting & Linting**: `uv run ruff check .`, `uv run black --check .`, `uv run isort --check-only --profile black .`
3. **Strict Static Typing**: `uv run mypy --strict app tests scripts`
4. **SAST Security**: `uv run bandit -c pyproject.toml -r app/`
5. **Cyclomatic Complexity**: `uv run xenon --max-absolute B --max-modules A --max-average A app/`
6. **Test Suite & Coverage**: `uv run pytest -q --cov=app --cov-fail-under=85`

## 3. Git & Branching Discipline
- Never commit or push directly to `main` or `master`.
- Always work on a dedicated branch (`feat/<scope>-<slug>`, `fix/<scope>-<slug>`, `refactor/<scope>-<slug>`).
- Use Google Conventional Commits (`feat(engine): add terraform json blast-radius parser`).
- Never use `--no-verify` or edit `.claude/**` guardrail files.
