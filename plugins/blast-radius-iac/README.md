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
| [`examples/policies/aegis-companion-prod.yaml`](examples/policies/aegis-companion-prod.yaml) | Default-deny Aegis-MCP policy allowing only the 4 read-only tools. |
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

```bash
uv run --directory "${AEGIS_MCP_HOME}" python -m app.stdio_wrap \
  --server-name blast-radius-iac --agent-id "${AEGIS_AGENT_ID}" \
  --environment prod --policy "${AEGIS_POLICY_PATH}" \
  -- uv run --directory "${BLAST_RADIUS_HOME}" python -m app.mcp_stdio
```

[`mcp_config.json`](mcp_config.json) contains both entries. Copy one into your
host's MCP configuration (Claude Desktop `claude_desktop_config.json`, Cursor
`.cursor/mcp.json`, Windsurf `mcp_config.json`). If your host doesn't expand
environment variables, replace each `${...}` placeholder with an absolute path:

| Placeholder | Meaning |
| :--- | :--- |
| `${BLAST_RADIUS_HOME}` | Your checkout of this repository. |
| `${BLAST_RADIUS_DB_PATH}` | Existing SQLite snapshot database (read-only). |
| `${AEGIS_MCP_HOME}` | Your checkout of Aegis-MCP. |
| `${AEGIS_POLICY_PATH}` | Absolute path to `examples/policies/aegis-companion-prod.yaml`. |
| `${AEGIS_AGENT_ID}` | Stable identifier of the calling host, e.g. `claude-desktop`. |
| `${AEGIS_SIGNING_KEY_PATH}` | Aegis-MCP Ed25519 checkpoint signing key. It is required in `prod`. |

Exposed tools (all `readOnlyHint: true`): `analyze_iac`, `simulate_compromise`,
`diff_plans`, `export_rego`.

## Example policies

| Policy | Consumer | Highlights |
| :--- | :--- | :--- |
| [`aegis-companion-prod.yaml`](examples/policies/aegis-companion-prod.yaml) | Aegis-MCP `prod`, `enforce` | `default_action: deny`, an exact 4-tool allowlist, per-tool `max_bytes`, token-bucket rate limits, and a velocity cap on `diff_plans`. |
| [`ci-gate-thresholds.yaml`](examples/policies/ci-gate-thresholds.yaml) | CI pipelines | `dev` (advisory: score 90, +$2000/mo) and `prod` (blocking: score 70, critical paths, +$500/mo) presets with ready-to-use `blast-radius check` args and Conftest namespaces. |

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
# Bundle integrity: manifests, skill frontmatter, policies, logo, zero emojis
uv run pytest -q tests/test_plugin_bundle.py

# The MCP server lists exactly the 4 read-only tools
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli","version":"0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | uv run python -m app.mcp_stdio

# Check that the Aegis-MCP companion policy loads (run inside the Aegis-MCP checkout)
uv run python -c "from app.policy import PolicyEngine; \
print(PolicyEngine.from_yaml_file('${BLAST_RADIUS_HOME}/plugins/blast-radius-iac/examples/policies/aegis-companion-prod.yaml').version)"
```

See [`skills/blast-radius-iac/SKILL.md`](skills/blast-radius-iac/SKILL.md) for
the full agent workflow. Project documentation lives at
<https://github.com/AlejandroCasa/blast-radius-iac>.
