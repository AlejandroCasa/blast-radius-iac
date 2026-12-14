# BlastRadius-IaC Pre-Deploy Guardrail Plugin

BlastRadius-IaC is a deterministic, 100% offline (`$0/mo`) pre-deploy security
and FinOps guardrail for Terraform plan JSON, Terraform HCL2, and Kubernetes
manifests. It runs before `apply`. It never calls a cloud API and never mutates
infrastructure. It provides:

- **Attack-path analysis** across IAM, network, and Kubernetes RBAC edges, with
  catalog-backed remediations.
- **Blast-radius simulation**: per-node compromise reach, depth, critical assets
  reached, and a weighted 0-100 score.
- **FinOps estimation** from an offline pricing catalog, including monthly cost
  deltas between a base and head plan.
- **PR tooling**: structural plan diffs, SARIF output, and a Markdown + SVG
  Security & FinOps brief.
- **Policy-as-code**: deterministic OPA/Rego v1 bundles for Conftest.
- **A read-only MCP server** (`stdio` and Streamable HTTP `/mcp`) designed to
  run behind the [Aegis-MCP](https://github.com/AlejandroCasa/aegis-mcp)
  zero-trust firewall.

## Bundle contents

| Path | Purpose |
| :--- | :--- |
| [`plugin.json`](plugin.json) | Marketplace manifest. |
| [`skills/blast-radius-iac/SKILL.md`](skills/blast-radius-iac/SKILL.md) | Agent skill: install, gate, query, export, and wrap BlastRadius-IaC. |
| `rules/` | Pre-deploy IaC and FinOps operating rules for agents while the plugin is active. |
| [`mcp_config.json`](mcp_config.json) | `mcpServers` template: direct `stdio` and Aegis-MCP-wrapped entries. |
| [`examples/policies/aegis-companion-prod.yaml`](examples/policies/aegis-companion-prod.yaml) | Default-deny Aegis-MCP `prod` policy allowing only the 4 read-only tools. |
| [`examples/policies/aegis-companion-dev.yaml`](examples/policies/aegis-companion-dev.yaml) | `dev` / `staging` shadow (`monitor`) starter for the monitor -> replay -> enforce rollout. |
| [`examples/policies/ci-gate-thresholds.yaml`](examples/policies/ci-gate-thresholds.yaml) | `dev` / `prod` presets for `blast-radius check` CI gates. |
| [`assets/logo.svg`](assets/logo.svg) | Plugin logo. |

## Installation

Requirements: Python 3.12+ and [uv](https://docs.astral.sh/uv/), or Docker.

```bash
git clone https://github.com/AlejandroCasa/blast-radius-iac.git
cd blast-radius-iac
uv sync --frozen
uv run blast-radius --version
```

To run the cockpit, REST API, and `/mcp` endpoint in a container instead:

```bash
docker build -t blast-radius-iac:local .
docker run --rm -p 8080:8080 blast-radius-iac:local
```

## MCP wiring

### Direct `stdio`

```bash
uv run python -m app.mcp_stdio --db-path "${BLAST_RADIUS_DB_PATH}"
```

`--db-path` points at an existing snapshot database. The server only reads it,
for `diff_plans` snapshot mode, and never creates it.

### Streamable HTTP (`/mcp`)

Start the app with `uv run uvicorn app.main:app --host 127.0.0.1 --port 8080`
(or the container above) and point any Streamable HTTP MCP client at
`http://127.0.0.1:8080/mcp`.

### Wrapped by Aegis-MCP (recommended for shared or prod hosts)

**Zero-clone (`uvx`, Aegis-MCP `v1.0.0` from PyPI)**. This is the
`blast-radius-iac-aegis` entry in [`mcp_config.json`](mcp_config.json):

```bash
uvx --from aegis-mcp-gateway==1.0.0 aegis-mcp-wrap \
  --server-name blast-radius-iac --agent-id "${AEGIS_AGENT_ID}" \
  --environment prod --policy "${AEGIS_POLICY_PATH}" --db-path "${AEGIS_DB_PATH}" \
  -- uv run --directory "${BLAST_RADIUS_HOME}" python -m app.mcp_stdio
```

**Local Aegis-MCP checkout (`--directory`)**, for development against an
unreleased Aegis-MCP:

```bash
uv run --directory "${AEGIS_MCP_HOME}" python -m app.stdio_wrap \
  --server-name blast-radius-iac --agent-id "${AEGIS_AGENT_ID}" \
  --environment prod --policy "${AEGIS_POLICY_PATH}" --db-path "${AEGIS_DB_PATH}" \
  -- uv run --directory "${BLAST_RADIUS_HOME}" python -m app.mcp_stdio
```

[`mcp_config.json`](mcp_config.json) contains two entries. Copy **one** of
them into your host's MCP configuration (Claude Desktop
`claude_desktop_config.json`, Cursor `.cursor/mcp.json`, Windsurf
`mcp_config.json`). Registering both exposes the same tools twice, and
Aegis-MCP scans flag that as cross-server shadowing.

| Entry | Command | Use when |
| :--- | :--- | :--- |
| `blast-radius-iac` | `uv run ... app.mcp_stdio` | Single-user workstation, no firewall. |
| `blast-radius-iac-aegis` | `uvx --from aegis-mcp-gateway==1.0.0 aegis-mcp-wrap ... -- uv run ... app.mcp_stdio` | Shared or production hosts (`prod`, `enforce`). |

The template contains no secrets and no machine-specific paths. If your host
doesn't expand environment variables, replace each `${...}` placeholder with an
absolute path:

| Placeholder | Meaning |
| :--- | :--- |
| `${BLAST_RADIUS_HOME}` | Your checkout of this repository. |
| `${BLAST_RADIUS_DB_PATH}` | Existing SQLite snapshot database (read-only). |
| `${AEGIS_MCP_HOME}` | Your Aegis-MCP checkout (local `--directory` workflow only). |
| `${AEGIS_POLICY_PATH}` | Absolute path to `examples/policies/aegis-companion-prod.yaml`. |
| `${AEGIS_DB_PATH}` | Aegis-MCP SQLite audit ledger (input for `replay`). |
| `${AEGIS_AGENT_ID}` | Stable identifier of the calling host, e.g. `claude-desktop`. |
| `${AEGIS_SIGNING_KEY_PATH}` | Aegis-MCP Ed25519 checkpoint signing key. It is required in `prod`. |

Exposed tools (all `readOnlyHint: true`): `analyze_iac`, `simulate_compromise`,
`diff_plans`, `export_rego`.

### Pre-flight: `aegis-mcp-scan`

Before you approve the server on a host, scan its tool definitions for
poisoning and cross-server shadowing. Use the live HTTP surface or the offline
manifest:

```bash
# Live: BlastRadius-IaC served on 127.0.0.1:8080 (see Streamable HTTP above)
uvx --from aegis-mcp-gateway==1.0.0 aegis-mcp-scan \
  --url http://127.0.0.1:8080/mcp --fail-on high

# Offline: deterministic manifest of the stdio server
uv run python -m app.mcp.companion manifest > blast-radius-manifest.json
uvx --from aegis-mcp-gateway==1.0.0 aegis-mcp-scan \
  --manifest blast-radius-manifest.json --fail-on high
```

### Rollout: monitor -> replay -> enforce

1. **Monitor** (`dev`/`staging`). Wrap with
   [`aegis-companion-dev.yaml`](examples/policies/aegis-companion-dev.yaml)
   in shadow mode. Every call is audited with `would_block`, and nothing is
   blocked:

   ```bash
   AEGIS_ENVIRONMENT=staging AEGIS_POLICY_MODE=monitor \
   uvx --from aegis-mcp-gateway==1.0.0 aegis-mcp-wrap \
     --server-name blast-radius-iac --agent-id "${AEGIS_AGENT_ID}" \
     --environment staging --db-path "${AEGIS_DB_PATH}" \
     --policy "${BLAST_RADIUS_HOME}/plugins/blast-radius-iac/examples/policies/aegis-companion-dev.yaml" \
     -- uv run --directory "${BLAST_RADIUS_HOME}" python -m app.mcp_stdio
   ```

2. **Replay**. Run the Aegis-MCP HTTP gateway over the same ledger
   (`AEGIS_DB_PATH`, admin `AEGIS_API_KEY` set) and shadow-replay the
   candidate policy. Replay re-evaluates each recorded call in its recorded
   environment, so replay the policy that covers that environment. Proceed
   only when `newly_blocked_count` is `0` for legitimate traffic:

   ```bash
   jq -n --rawfile policy examples/policies/aegis-companion-dev.yaml \
     '{policy_yaml: $policy, server_name: "blast-radius-iac"}' \
   | curl -s -X POST http://127.0.0.1:8000/api/v1/policies/replay \
       -H "X-API-Key: ${AEGIS_API_KEY}" -H "Content-Type: application/json" -d @-
   ```

3. **Enforce**. Set `AEGIS_POLICY_MODE=enforce` in `dev`/`staging`, then
   promote to `prod` with
   [`aegis-companion-prod.yaml`](examples/policies/aegis-companion-prod.yaml)
   (`--environment prod`, `AEGIS_SIGNING_KEY_PATH` set). Blocked calls return
   JSON-RPC error `-32003`.

## Example policies

| Policy | Consumer | Highlights |
| :--- | :--- | :--- |
| [`aegis-companion-prod.yaml`](examples/policies/aegis-companion-prod.yaml) | Aegis-MCP `prod`, `enforce` | `default_action: deny`, an exact 4-tool allowlist, a `deny_tools` defense-in-depth clause (`*_apply*`, `*_destroy*`, `*_delete*`, `*_write*`), `taint_rules` marking `analyze_iac` and `diff_plans` as `private_data`, per-tool `max_bytes`, token-bucket rate limits, and a velocity cap on `diff_plans`. |
| [`aegis-companion-dev.yaml`](examples/policies/aegis-companion-dev.yaml) | Aegis-MCP `dev`/`staging`, `monitor` | `default_action: allow` with the same allowlist, deny globs, taint rules, and `max_bytes` caps as prod. Rate limits are looser, so `would_block` predicts prod enforcement. |
| [`ci-gate-thresholds.yaml`](examples/policies/ci-gate-thresholds.yaml) | CI pipelines | `dev` (advisory: score 90, +$2000/mo) and `prod` (blocking: score 70, critical paths, +$500/mo) presets with ready-to-use `blast-radius check` args and Conftest namespaces. |

The `private_data` taint mitigates the lethal trifecta. Plans and state carry
account ids, ARNs, and network layout. If the same agent session also reads
untrusted web content, Aegis-MCP denies every egress sink.

Apply the `prod` preset and the Conftest bundle in CI:

```bash
uv run blast-radius check plan.json --base base-plan.json \
  --max-blast-score 70 --fail-on-critical-path --max-finops-delta 500 \
  --sarif blast-radius.sarif --brief pr-brief.md
uv run blast-radius export-rego --target all --output-dir policy/
conftest test --policy policy/ --namespace blastradius.terraform plan.json
```

## Verification

```bash
# Bundle integrity and end-to-end companion checks (offline, no Aegis-MCP needed)
uv run pytest -q tests/test_plugin_bundle.py tests/test_aegis_companion_integration.py

# Companion policies: exact allowlist, deny globs, taint, max_bytes, rate limits
uv run python -m app.mcp.companion verify-policy \
  plugins/blast-radius-iac/examples/policies/aegis-companion-prod.yaml --environment prod
uv run python -m app.mcp.companion verify-policy \
  plugins/blast-radius-iac/examples/policies/aegis-companion-dev.yaml --environment staging

# Anti-poisoning audit of tools/list (read-only hints, no hidden instructions)
uv run python -m app.mcp.companion audit-tools

# The MCP server lists exactly the 4 read-only tools
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli","version":"0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | uv run python -m app.mcp_stdio

# Check that the policy loads with the real Aegis-MCP engine (inside an Aegis-MCP checkout)
uv run python -c "from app.policy import PolicyEngine; \
print(PolicyEngine.from_yaml_file('${BLAST_RADIUS_HOME}/plugins/blast-radius-iac/examples/policies/aegis-companion-prod.yaml').version)"
```

See [`skills/blast-radius-iac/SKILL.md`](skills/blast-radius-iac/SKILL.md) for
the full agent workflow. Project documentation lives at
<https://github.com/AlejandroCasa/blast-radius-iac>.
