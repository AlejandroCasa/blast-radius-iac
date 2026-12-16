# Backlog — BlastRadius-IaC

## Sprint 2026-W49 (Kickoff · Dual-Harness `slot_2`)

### P0 — Foundation, Graph Engine & Editorial Cockpit
- [x] `repo/init-and-dual-harness`: Minimal `L2` `python-service` skeleton (`uv`, FastAPI, SQLite config, `Makefile`, canonical `README.md`, `.claude/` Dual-Harness guards, CI workflow, Dockerfile, 100% initial test coverage).
- [x] `engine/iac-graph-and-attack-paths`: Deterministic parser for `terraform show -json` plans and Kubernetes YAML manifests building a directed dependency graph (`nodes`, `edges`, `blast_radius_score`, critical privilege-escalation paths from public ingress to `iam:*`/`cluster-admin`/DBs, and deterministic monthly FinOps delta). Include 3 realistic built-in demo scenarios (Public S3 + Over-Privileged Lambda, Exposed K8s Pod to `cluster-admin`, Multi-AZ RDS + NAT Gateway Cost Spike).
- [x] `ui/interactive-blast-graph-cockpit`: Taste-driven editorial interactive SVG/Canvas graph cockpit (`app/templates/index.html` + native ES Modules) with zero-emoji iconography, node click blast-radius highlight, critical attack-path overlay, FinOps cost impact drawer, remediation diff preview (Terraform / OPA Rego / `NetworkPolicy`), and 1-click SVG/PNG export for technical reviews.

### P1 — Deferred & Consolidated into W50
- [x] `persistence/sqlite-snapshot-diff`: Consolidated into `W50` (`engine/sqlite-wal-and-graph-diff`, `feat/w50-p0-sprint`, `d95938e`, `2026-12-07`).
- [x] `remediation/opa-rego-exporter`: Consolidated into `W50` (`policy/declarative-catalog-and-verified-rego`, `feat/w50-p1-sprint`, `f56ae46`, `2026-12-09`).

## Sprint 2026-W50 (Engine Depth, CI/MCP Integration & Visual Product)

### Technical Objectives (5)
- [x] `engine/sqlite-wal-and-graph-diff`: Implement SQLite WAL snapshot persistence (`app/store.py`, SHA-256 payload indexing) and structural graph diffing (`base` vs `head`) computing added/removed nodes, new/resolved attack paths, blast-radius delta, and FinOps cost delta. (`feat/w50-p0-sprint`, `d95938e`, `2026-12-07`)
- [x] `engine/hybrid-irsa-linker-and-hcl2`: Implement cross-layer `hybrid` graph linking between Kubernetes (`ServiceAccount` IRSA/Workload Identity annotations, `Pod`) and Terraform AWS IAM roles, plus lightweight HCL2 (`.tf`) parsing fallback when `terraform show -json` is unavailable. (`feat/w50-p0-sprint`, `5f7bcc1`, `2026-12-07`)
- [x] `cli/deterministic-check-and-sarif`: Expose a zero-server `blast-radius check` CLI entrypoint in `pyproject.toml` with configurable CI gates (`--max-blast-score`, `--fail-on-critical-path`, `--max-finops-delta`) and SARIF 2.1.0 output for GitHub Code Scanning. (`feat/w50-p0-sprint`, `76b1636`, `2026-12-07`)
- [x] `policy/declarative-catalog-and-verified-rego`: Externalize attack-path heuristics, FinOps pricing tables, and remediation templates into versioned YAML catalogs, and export deterministic OPA/Rego Conftest policies validated in tests (`opa check` / `conftest`). (`feat/w50-p1-sprint`, `f56ae46`, `2026-12-09`)
- [x] `mcp/embedded-readonly-server`: Expose deterministic read-only MCP tools (`analyze_iac`, `simulate_compromise`, `diff_plans`, `export_rego`) over `stdio` / Streamable HTTP reusing `app/engine` and Pydantic v2 contracts (`$0/mes`, offline). (`feat/w51-p0-sprint`, `2108d71`, `2026-12-14`)

### Product & UX Objectives (5)
- [x] `ui/pr-blast-diff-comparator`: Visual Before/After PR comparator in the cockpit highlighting closed attack paths (green), newly introduced paths (red), and monthly FinOps delta banner. (`feat/w50-p0-sprint`, `9cb62ca`, `2026-12-07`)
- [x] `ui/interactive-what-if-remediation`: Live "What-If" remediation toggles in the inspector (e.g., restrict `0.0.0.0/0`, scope `iam:*`, attach `NetworkPolicy`) that recalculate `blast_radius_score` and FinOps savings in real time. (`feat/w50-p1-sprint`, `f3aa0da`, `2026-12-09`)
- [x] `ui/cross-layer-identity-pivot-view`: Unified visualization of cross-layer attack chains (`Ingress -> Pod -> ServiceAccount/IRSA -> AWS IAM -> RDS/S3`) highlighting the exact identity pivot node. (`feat/w50-p1-sprint`, `96ae654`, `2026-12-09`)
- [x] `export/pr-security-finops-brief`: 1-click and API export of an executive Markdown + embedded SVG brief ready for Pull Requests (risk summary, critical paths table, top cost drivers, collapsible HCL/Rego patches). (`feat/w51-p0-sprint`, `631ca4f`, `2026-12-14`)
- [x] `scenarios/ai-infra-and-multicloud-catalog`: Expand built-in demo scenarios with high-impact modern patterns (exposed RAG/Vector DB + S3 bucket with Bedrock/Vertex role, unencrypted Terraform state + wildcard CI/CD OIDC, K8s GPU node pool FinOps spike). (`feat/w51-p0-sprint`, `ed579fd`, `2026-12-14`)

## Sprint 2026-W51 (Marketplace Skill & Aegis-MCP Companion Suite)

### Plugin, Skill & Ecosystem Refinements
- [x] `plugin/marketplace-skill-and-mcp-bundle`: Package `plugins/blast-radius-iac/` mirroring `plugins/aegis-mcp/` (`plugin.json`, `mcp_config.json`, `skills/blast-radius-iac/SKILL.md`, `rules/AGENTS.md`, `examples/policies/`, `assets/logo.svg`) as a publishable pre-deploy IaC & FinOps guardrail companion to `aegis-mcp`. (`feat/w51-p0-sprint`, `553fa0b`, `2026-12-14`)
- [x] `plugin/aegis-mcp-companion-hardening`: Refine skill workflows, policy templates, and end-to-end Aegis-MCP + BlastRadius-IaC integration improvements identified during W50 execution. (`feat/w51-p0-sprint`, `bfc6be8`, `2026-12-14`)

### Discovered SecOps / Maintenance Debt (L2 Parity)
- [x] `ci/pin-workflow-actions-and-semgrepignore`: Pin GitHub Actions (`actions/checkout`, `astral-sh/setup-uv`) to commit SHAs with `persist-credentials: false` (`zizmor` findings in `.github/workflows/ci.yml`), and add `.semgrepignore` scoping out intentionally vulnerable demo fixtures in `app/engine/fixtures/`. (`feat/w51-p0-sprint`, `9342fa0`, `2026-12-14`)
- [x] `ui/playwright-browser-diff-smoke`: Manually/automatically click through Compare PR -> Load Sample PR, path highlight switching, and SVG/PNG 2x export in a real headless browser. (`feat/w51-p0-sprint`, `72af284`, `2026-12-14`)

### P1 — Path to v1.0.0 GA & Packaging
- [x] `secops/svg-sanitizer-and-mcp-protocol-hardening`: Harden `app/engine/brief_svg.py` (`sanitize_svg`) with `defusedxml` fail-closed XML parsing + strict SVG element/attribute allowlist, verify JSON-RPC 2.0 / MCP `2025-03-26` conformance (`tests/test_mcp_conformance.py`, strict RFC 8259 JSON, `Accept` 406, session protocol mismatch, malformed `Origin`), and add deterministic `hypothesis` fuzzing over HCL2 and Kubernetes YAML parsers (`tests/test_parsers_fuzz.py`, recursion bounds and finite quantity handling, `99.77%` branch coverage). (`feat/w51-p1-sprint`, `789fee9`, `2026-12-16`)
- [x] `release/v1.0.0-ga-prep-and-pypi-packaging`: Align `1.0.0` version parity (`pyproject.toml`, `app/__init__.py`, `plugins/blast-radius-iac/plugin.json`, `uv.lock`, `tests/test_health.py`), author `CHANGELOG.md` and `SECURITY.md`, verify `uv build` wheel packaging and isolated `blast-radius` CLI execution, add hardened `k8s/` manifests + `policy/k8s.rego` (`conftest` 40/40 passed), and leave `feat/w51-p1-sprint` ready for human merge to `main` + `v1.0.0`. (`feat/w51-p1-sprint`, `e6f1359`, `2026-12-16`)
