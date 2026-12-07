# BlastRadius-IaC

Local-first interactive blast-radius, IAM/Kubernetes attack-path, and deterministic FinOps simulator for Terraform plans (`terraform show -json` / HCL) and Kubernetes manifests.

## Architecture

```mermaid
flowchart LR
    Input["Terraform Plan JSON / K8s YAML"] --> Parser["IaC Graph Parser"]
    Parser --> Engine["Blast Radius & Attack-Path Engine"]
    Engine --> FinOps["Deterministic FinOps Cost Model"]
    Engine --> API["FastAPI REST API (/api/v1)"]
    FinOps --> API
    API --> UI["Editorial Graph Cockpit (ES Modules + SVG)"]
    API --> Store["SQLite WAL Snapshot Store"]
```

## Tech Stack

- **Runtime & API**: Python 3.12 (`uv`), FastAPI, Pydantic v2, `pydantic-settings`.
- **Persistence**: SQLite (`WAL` mode) for local zero-cost analysis snapshots.
- **Web UI**: Semantic HTML templates (`app/templates/`), hairline design tokens (`app/static/css/`), and native ES Modules (`app/static/js/`).
- **Quality & DevSecOps (`L2`)**: `ruff`, `black`, `isort`, `mypy --strict`, `bandit`, `xenon`, `pytest` (`>= 85%` branch coverage), multi-stage non-root `Dockerfile`.

## Quick Start

```bash
make install
make dev
```

Open `http://127.0.0.1:8080` to access the cockpit (including the Before/After **Compare PR** diff view), or verify health at `GET /health`.

Run the zero-server CLI gate and export SARIF 2.1.0 locally or in CI:

```bash
uv run blast-radius check path/to/plan.json --max-blast-score 70 --fail-on-critical-path --sarif blast-radius.sarif
```

## Configuration

Copy `.env.example` to `.env` and adjust as needed:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `BLAST_APP_NAME` | `BlastRadius-IaC` | Service display name |
| `BLAST_ENV` | `development` | Runtime environment (`development`, `test`, `production`) |
| `BLAST_DB_PATH` | `blast_radius.db` | Local SQLite WAL snapshot database path |
| `BLAST_LOG_LEVEL` | `INFO` | Structured log verbosity |

## Verification & Security Gates

Run the full `L2` local verification gate (1:1 parity with GitHub Actions CI):

```bash
make check
```
