# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | Yes                |
| < 1.0   | No                 |

Security fixes are released as patch versions of the latest supported minor
line. Please upgrade to the newest `1.0.x` release before reporting.

## Reporting a Vulnerability

Please report vulnerabilities privately. **Do not open a public issue, pull
request, or discussion for a suspected vulnerability.**

Use one of these channels:

1. **GitHub Security Advisories** (preferred):
   <https://github.com/AlejandroCasa/blast-radius-iac/security/advisories/new>
2. **Email**: `a.casarodriguez@gmail.com` with the subject prefix
   `[SECURITY] blast-radius-iac`.

Include as much of the following as you can:

- Affected version (`blast-radius --version`) and installation method
  (wheel, container image, plugin).
- Component (parser, engine, cockpit UI, CLI, SARIF/Rego export, PR brief,
  MCP server, Kubernetes manifests).
- A minimal reproducer: input file, command line, or request payload. Please
  use synthetic data only and never send real credentials or state files.
- Impact assessment and any suggested fix.

## Response Targets

This is a maintainer-run project; these are good-faith targets, not
contractual SLAs.

| Stage                         | Target                       |
| ----------------------------- | ---------------------------- |
| Acknowledgement of report     | 3 business days              |
| Initial triage and severity   | 7 business days              |
| Fix for Critical / High       | 30 days                      |
| Fix for Medium / Low          | Next scheduled release       |

We follow coordinated disclosure: we will agree on a disclosure date with the
reporter, publish a GitHub Security Advisory with a CVE where applicable, and
credit the reporter unless they prefer to remain anonymous. We ask reporters to
allow up to 90 days before public disclosure.

## Scope

In scope:

- The `blast-radius-iac` Python package (`app/`), including the parsers,
  analysis engine, FastAPI cockpit, CLI, SARIF/Rego/brief exporters, and the
  `stdio` and Streamable HTTP MCP servers.
- The `Dockerfile`, the `k8s/` manifests, and `policy/k8s.rego`.
- The `plugins/blast-radius-iac/` plugin bundle and its Aegis-MCP companion
  policies.

Out of scope:

- Findings that require a malicious local administrator or a modified build.
- Vulnerabilities in third-party dependencies without a demonstrated impact on
  BlastRadius-IaC (please report those upstream).
- The accuracy of FinOps estimates or risk heuristics, unless it causes a
  security gate to be bypassed.
- Denial of service through unbounded inputs on a deployment that ignores the
  documented resource limits.

## Security Architecture Invariants

These invariants are enforced by tests and CI; a violation is a security bug.

- **100% offline, $0 operation.** Analysis never calls live cloud APIs, never
  runs `terraform apply`, and never calls paid or external LLM endpoints. All
  parsing, blast-radius simulation, attack-path traversal, and FinOps
  estimation are deterministic and local.
- **Read-only MCP.** The embedded MCP server exposes analysis and lookup tools
  only. It never writes infrastructure, never executes shell commands, and
  never creates the snapshot database or schema; snapshots are only read when
  an existing database is present.
- **Sanitized SVG.** SVG in PR briefs is stripped of DTD/entity declarations,
  scripts, event handlers, and external references, and the result is
  validated with `defusedxml`.
- **Safe parsing.** YAML is loaded with safe loaders, and the IaC parsers are
  fuzzed with Hypothesis so malformed input fails closed.
- **Least-privilege runtime.** The container runs as non-root `UID 10001`.
  The Kubernetes manifests enforce `runAsNonRoot`, `RuntimeDefault` seccomp,
  `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, dropped
  capabilities, resource limits, no service account token automount, and
  default-deny NetworkPolicies, verified by `conftest test k8s/ -p policy/`.
- **Zero-secret and OSINT hygiene.** The repository, fixtures, and generated
  reports contain no real credentials, account IDs, or personal data. Sample
  plans use synthetic identifiers only.
- **Supply chain.** Dependencies are locked with `uv.lock`, and CI actions are
  pinned to full commit SHAs and scanned with `zizmor` and `semgrep`.
