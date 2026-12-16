# Changelog

All notable changes to BlastRadius-IaC are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-16

First general-availability release. BlastRadius-IaC is a deterministic,
100% offline pre-deploy security and FinOps guardrail for Terraform plans,
Terraform HCL2, and Kubernetes manifests.

### Added

#### Parsers and graph engine
- `terraform show -json` plan parser that builds a typed resource graph with
  IAM, network, and data-flow relationships.
- HCL2 fallback parser for raw `.tf` files and directories when no plan JSON is
  available.
- Kubernetes manifest parser covering workloads, Services, Ingresses,
  ServiceAccounts, RBAC Roles and Bindings, NetworkPolicies, Secrets, and
  HorizontalPodAutoscalers.
- Hybrid workload-identity linker that joins Kubernetes ServiceAccounts to AWS
  IAM roles through IRSA annotations, enabling cross-layer attack paths.
- Externalized YAML catalogs (`app/catalogs/`) for heuristics, remediations,
  and FinOps pricing.

#### Analysis
- Deterministic blast-radius engine: per-resource impact scoring, an overall
  0-100 blast score, and attack-path traversal from exposed entrypoints to
  crown-jewel data, identity, and cluster-admin assets.
- Deterministic FinOps estimator with monthly cost per resource and
  right-sizing hints for NAT, RDS Multi-AZ, GPU inference, and Kubernetes
  workloads.
- Built-in scenarios: public S3 with over-privileged Lambda, exposed K8s pod
  with cluster-admin, Multi-AZ RDS with NAT cost spike, unencrypted tfstate
  with wildcard OIDC trust, RAG vector DB on Bedrock and Vertex, K8s GPU
  inference FinOps spike, and hybrid EKS IRSA.

#### Cockpit UI
- Editorial SVG blast-radius cockpit built on native ES Modules with inline
  SVG iconography and zero Unicode emojis.
- Before/After PR Blast Diff comparator with structural graph diff and FinOps
  delta.
- Interactive What-If remediation simulator.
- Cross-layer identity pivot view for Kubernetes-to-cloud IAM paths.
- SVG and 2x PNG export of the current graph.

#### Persistence
- SQLite snapshot store in WAL mode for analysis history and PR diffs
  (`BLAST_DB_PATH`).

#### CLI and CI integration
- `blast-radius` console script with `check`, `export-rego`, and `mcp`
  subcommands.
- CI gates: `--max-blast-score`, `--fail-on-critical-path`, and
  `--max-finops-delta` with base/head diffing.
- SARIF 2.1.0 export for GitHub code scanning.
- PR Security & FinOps Brief in Markdown with an SVG chart.
- Conftest OPA/Rego exporter (`import rego.v1`) for Terraform, Kubernetes, and
  combined bundles, verified against a real `conftest` binary.

#### MCP and plugin
- Embedded read-only Model Context Protocol server over `stdio` and
  Streamable HTTP.
- `plugins/blast-radius-iac/` marketplace plugin with an MCP bundle and `uvx`
  configuration.
- Aegis-MCP companion policies for zero-trust, read-only production use, plus
  an offline verifier.

#### Deployment and release
- Hardened Kubernetes manifests (`k8s/`): non-root UID/GID `10001`,
  `RuntimeDefault` seccomp, read-only root filesystem, all capabilities
  dropped, CPU/memory limits, `/health` probes, and default-deny
  NetworkPolicies.
- `policy/k8s.rego` Conftest governance policy for the project's own
  manifests (`make k8s-policy`).
- PyPI-ready packaging via `uv build` with all catalogs, fixtures, templates,
  and static assets shipped as package data (`make build`).
- `CHANGELOG.md` and `SECURITY.md`.

### Security
- SVG sanitizer for the PR brief hardened with `defusedxml`.
- MCP protocol conformance hardening for the read-only tool surface.
- Property-based fuzzing (Hypothesis) of the IaC parsers.
- Non-root (`UID 10001`) multi-stage container image with a health check.
- CI workflow actions pinned to full commit SHAs, `persist-credentials: false`
  checkouts, and `zizmor` and `semgrep` scans.

[Unreleased]: https://github.com/AlejandroCasa/blast-radius-iac/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/AlejandroCasa/blast-radius-iac/releases/tag/v1.0.0
