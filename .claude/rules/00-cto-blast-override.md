# CTO Governance Override for Everything Claude Code (`affaan-m/ECC`)

> **Precedence**: `CRITICAL (Priority 00)` — This rule binds all `affaan-m/ECC` subagents (`planner`, `architect`, `tdd-guide`, `code-reviewer`, `security-reviewer`, `build-error-resolver`) and skills to the **BlastRadius-IaC L2 CTO Standard**.

## 1. ECC Toolchain Binding Matrix (Zero Collision)

Whenever an ECC skill, command (`/tdd`, `/plan`, `/code-review`, `/verify`), or subagent instructs you to run tests, linters, type checks, or package operations, **always translate the generic command to this exact `uv` command**:

| ECC Generic Action | Mandatory BlastRadius-IaC Command (`uv`) | Gate Requirement (`L2`) |
| :--- | :--- | :--- |
| Install / sync deps | `uv sync --frozen` | Never use `pip`, `pip3`, `poetry`, or unmanaged `venv` |
| Run TDD test cycle | `uv run pytest -v --cov=app --cov-report=term-missing --cov-fail-under=85` | `0` warnings (`filterwarnings = ["error"]`), `>= 85%` branch coverage |
| Format & sort imports | `uv run black --check . && uv run isort --check-only --profile black .` | 88-char line length, Black profile |
| Fast Linter | `uv run ruff check .` | `0` errors |
| Static Type Check | `uv run mypy --strict app tests scripts` | 100% strict type annotations required |
| Complexity Gate | `uv run xenon --max-absolute B --max-modules A --max-average A app/` | Max function rank `B`, module/average `A` |
| Security SAST | `uv run bandit -c pyproject.toml -r app/` | `0` medium/high issues |

## 2. Design & Operational Invariants

1. **100% Local & Zero-Cost (`$0/mes`)**: Never invoke live cloud APIs, `terraform apply`, or paid external LLM endpoints. All parsing, blast-radius simulation, attack-path traversal, and FinOps estimation must remain deterministic and offline.
2. **Editorial Zero-Emoji UI Invariant**: Never introduce Unicode emojis into `app/templates/**` or `app/static/**` (`.js`, `.css`, `.html`). Use crisp inline SVG iconography and hairline editorial typography designed for executive screenshots.
3. **Immutable Guardrails**: Editing `.claude/**`, `.pre-commit-config.yaml`, `AGENTS.md`, `CLAUDE.md`, or `scripts/claude_blast_guard.py` is blocked by the `PreToolUse` hook.
4. **Stop Gate Lock**: The `Stop` hook enforces zero-emoji UI compliance and all 7 `L2` CTO Quality Gates (`>= 85%` coverage) before turn completion.
