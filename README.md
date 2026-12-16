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

## Packaging

Build the sdist and wheel (written to the git-ignored `dist/`). The wheel ships every catalog, fixture, template, and static asset as package data:

```bash
make build
uv run --isolated --no-project --with dist/blast_radius_iac-1.0.0-py3-none-any.whl -- blast-radius --help
```

## Kubernetes

Hardened manifests live in `k8s/`: non-root UID/GID `10001`, `RuntimeDefault` seccomp, read-only root filesystem with `emptyDir` volumes for `/tmp` and `/data` (`BLAST_DB_PATH=/data/blast_radius.db`), all capabilities dropped, CPU/memory limits, `/health` probes on port `8080`, a `ClusterIP` service, and default-deny NetworkPolicies. Build the `blast-radius-iac:1.0.0` image, then verify the manifests against `policy/k8s.rego` before applying them:

```bash
docker build -t blast-radius-iac:1.0.0 .
make k8s-policy   # conftest test k8s/ -p policy/
kubectl create namespace blast-radius-iac
kubectl apply -f k8s/
```

## Release & Security

- Release notes: [`CHANGELOG.md`](CHANGELOG.md) (Keep a Changelog, SemVer).
- Supported versions and private vulnerability reporting: [`SECURITY.md`](SECURITY.md).
