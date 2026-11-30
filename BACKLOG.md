# Backlog — BlastRadius-IaC

## Sprint 2026-W49 (Kickoff · Dual-Harness `slot_2`)

### P0 — Foundation, Graph Engine & Editorial Cockpit
- [x] `repo/init-and-dual-harness`: Minimal `L2` `python-service` skeleton (`uv`, FastAPI, SQLite config, `Makefile`, canonical `README.md`, `.claude/` Dual-Harness guards, CI workflow, Dockerfile, 100% initial test coverage).
- [x] `engine/iac-graph-and-attack-paths`: Deterministic parser for `terraform show -json` plans and Kubernetes YAML manifests building a directed dependency graph (`nodes`, `edges`, `blast_radius_score`, critical privilege-escalation paths from public ingress to `iam:*`/`cluster-admin`/DBs, and deterministic monthly FinOps delta). Include 3 realistic built-in demo scenarios (Public S3 + Over-Privileged Lambda, Exposed K8s Pod to `cluster-admin`, Multi-AZ RDS + NAT Gateway Cost Spike).
- [ ] `ui/interactive-blast-graph-cockpit`: Taste-driven editorial interactive SVG/Canvas graph cockpit (`app/templates/index.html` + native ES Modules) with zero-emoji iconography, node click blast-radius highlight, critical attack-path overlay, FinOps cost impact drawer, remediation diff preview (Terraform / OPA Rego / `NetworkPolicy`), and 1-click SVG/PNG export for technical reviews.

### P1 — Remediation & Persistence (W49 / W50)
- [ ] `persistence/sqlite-snapshot-diff`: Persist analysis runs in SQLite WAL and compute before/after blast-radius & FinOps diffs across two Terraform plans.
- [ ] `remediation/opa-rego-exporter`: Export deterministic OPA/Rego Conftest policies blocking detected critical attack paths.
