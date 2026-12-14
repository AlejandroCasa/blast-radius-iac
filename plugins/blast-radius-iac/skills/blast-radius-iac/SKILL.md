---
name: blast-radius-iac
description: Run deterministic, offline pre-deploy IaC security and FinOps checks with BlastRadius-IaC (Terraform plan JSON, Terraform HCL2, Kubernetes YAML). Use when gating a PR or deploy on attack paths, blast-radius score, or monthly cost deltas, generating SARIF or a PR brief, exporting Conftest Rego policies, or exposing the read-only MCP tools behind Aegis-MCP.
---

# BlastRadius-IaC Pre-Deploy Guardrail

Use this skill to analyze infrastructure changes **before** they are applied.
BlastRadius-IaC builds a resource graph from Terraform or Kubernetes input,
traces IAM/K8s attack paths, simulates per-node compromise blast radius, and
estimates the monthly FinOps impact. Everything is deterministic and 100%
offline: no cloud credentials, no live APIs, `$0/mo`. Always follow the
plugin's operating rules (the `rules/` directory of this bundle) while this
skill is active. Paths below are relative to the plugin bundle root
(`plugins/blast-radius-iac/`).

## 1. Quick installation

**From source (uv)**:

```bash
git clone https://github.com/AlejandroCasa/blast-radius-iac.git
cd blast-radius-iac
uv sync --frozen
uv run blast-radius --version
```

**Docker (cockpit + REST API + `/mcp`)**:

```bash
docker build -t blast-radius-iac:local .
docker run --rm -p 8080:8080 blast-radius-iac:local
curl -s http://127.0.0.1:8080/health
```

**MCP over `stdio`** (one JSON-RPC message per line):

```bash
uv run python -m app.mcp_stdio --db-path blast_radius.db
# equivalent: uv run blast-radius mcp --db-path blast_radius.db
```

`--db-path` is optional and only used read-only by `diff_plans` snapshot mode.
The MCP server never creates or writes the database.

**MCP over Streamable HTTP**: start the app
(`uv run uvicorn app.main:app --host 127.0.0.1 --port 8080`) and point the
client at `http://127.0.0.1:8080/mcp`.

The `mcp_config.json` template has two `mcpServers` entries: a direct
`blast-radius-iac` entry and a `blast-radius-iac-aegis` entry wrapped by
Aegis-MCP. Replace `${BLAST_RADIUS_HOME}`, `${BLAST_RADIUS_DB_PATH}`, and the
`AEGIS_*` placeholders with absolute paths if your host does not expand
environment variables.

## 2. Pre-deploy analysis and CI gate

Produce the input without applying anything, then run the gate:

```bash
terraform plan -out=tfplan && terraform show -json tfplan > plan.json

uv run blast-radius check plan.json \
  --k8s manifests/workloads.yaml \
  --base base-plan.json \
  --max-blast-score 70 \
  --fail-on-critical-path \
  --max-finops-delta 500 \
  --sarif blast-radius.sarif \
  --brief pr-brief.md
```

| Flag | Gate |
| :--- | :--- |
| `--max-blast-score 0..100` | Fails when the overall blast-radius score is above the threshold. |
| `--fail-on-critical-path` | Fails when any critical attack path is found. |
| `--max-finops-delta USD` | Fails when monthly cost grows by more than `USD`. Requires `--base`. |
| `--sarif PATH` | Writes SARIF for code-scanning upload (`-` = stdout). |
| `--brief PATH` | Writes the PR Security & FinOps Markdown brief (`-` = stdout). |
| `--output json` | Prints machine-readable JSON instead of text. |

Start from the `dev` and `prod` presets in
`examples/policies/ci-gate-thresholds.yaml`. A non-zero exit code means the
gate failed: post the brief on the PR and stop the deploy.

## 3. Read-only MCP tools and REST API

The MCP server exposes exactly these 4 tools. All are annotated
`readOnlyHint: true`, `destructiveHint: false`, and `openWorldHint: false`:

| Tool | Arguments | Returns |
| :--- | :--- | :--- |
| `analyze_iac` | exactly one of `payload` / `scenario_id`, optional `format` | Graph, attack paths with remediations, blast score, FinOps summary. |
| `simulate_compromise` | `node_id` + one of `payload` / `scenario_id` | Reachable nodes, depth, weighted 0-100 score, critical assets. |
| `diff_plans` | `base_payload` + `head_payload`, or `base_snapshot_id` + `head_snapshot_id` | Added/removed nodes and edges, new/resolved paths, score and cost deltas. |
| `export_rego` | optional `target` (`all`/`terraform`/`kubernetes`) and scope | Conftest Rego v1 bundle. |

The same engine is available over REST under `/api/v1`:

| Endpoint | Purpose |
| :--- | :--- |
| `POST /api/v1/brief` | PR Security & FinOps brief (scenario, payload, or base/head pair). |
| `POST /api/v1/diff` | Structural security and FinOps diff of two payloads or snapshots. |
| `POST /api/v1/whatif` | Re-score an analysis with remediation toggles applied. |
| `GET /api/v1/policies/rego` | Conftest Rego bundle for the remediation catalog. |

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/diff \
  -H "Content-Type: application/json" \
  -d "{\"base_payload\": $(jq -Rs . < base-plan.json), \"head_payload\": $(jq -Rs . < plan.json)}"
```

## 4. Policy export and Conftest enforcement

Export the Rego bundle and enforce it alongside the blast-radius gate:

```bash
uv run blast-radius export-rego --target all --output-dir policy/
conftest test --policy policy/ --namespace blastradius.terraform plan.json
conftest test --policy policy/ --namespace blastradius.kubernetes manifests/
conftest test --combine --policy policy/ \
  --namespace blastradius.kubernetes.combined manifests/
```

Scope the bundle to the risk flags of one change with `--input plan.json`, or
to a built-in scenario with `--scenario <id>`. The export is deterministic, so
commit `policy/` and fail CI when a re-export produces a diff.

## 5. Companion integration with Aegis-MCP

On shared or production agent hosts, never expose BlastRadius-IaC directly.
Wrap it with the Aegis-MCP `stdio` firewall and the bundled read-only policy.

**Zero-clone (`uvx`, Aegis-MCP `v1.0.0`)**. This matches the
`blast-radius-iac-aegis` entry in `mcp_config.json`:

```bash
uvx --from aegis-mcp-gateway==1.0.0 aegis-mcp-wrap \
  --server-name blast-radius-iac --agent-id "${AEGIS_AGENT_ID}" \
  --environment prod --db-path "${AEGIS_DB_PATH}" \
  --policy "${BLAST_RADIUS_HOME}/plugins/blast-radius-iac/examples/policies/aegis-companion-prod.yaml" \
  -- uv run --directory "${BLAST_RADIUS_HOME}" python -m app.mcp_stdio
```

**Local Aegis-MCP checkout (`--directory`)**:

```bash
uv run --directory "${AEGIS_MCP_HOME}" python -m app.stdio_wrap \
  --server-name blast-radius-iac --agent-id "${AEGIS_AGENT_ID}" \
  --environment prod --db-path "${AEGIS_DB_PATH}" \
  --policy "${BLAST_RADIUS_HOME}/plugins/blast-radius-iac/examples/policies/aegis-companion-prod.yaml" \
  -- uv run --directory "${BLAST_RADIUS_HOME}" python -m app.mcp_stdio
```

`examples/policies/aegis-companion-prod.yaml` is the `prod` policy for this
server:

- It sets `default_action: deny` and allowlists exactly the 4 tools above.
- A `deny_tools` clause (`*_apply*`, `*_destroy*`, `*_delete*`, `*_write*`)
  wins over any allowlist.
- Its `taint_rules` classify `analyze_iac` and `diff_plans` as `private_data`.
  If a session holding plan or state data also reads untrusted web content,
  Aegis-MCP denies every egress sink (lethal trifecta defense).
- It caps argument size with `max_bytes` and rate-limits every tool.

Blocked calls return JSON-RPC error `-32003`, and every call is recorded in the
Aegis-MCP hash-chained audit ledger.

**Pre-flight scan**. Run this before approving the server on a host. Exit code
`1` means findings at or above `--fail-on`:

```bash
uvx --from aegis-mcp-gateway==1.0.0 aegis-mcp-scan \
  --url http://127.0.0.1:8080/mcp --fail-on high
# offline alternative
uv run python -m app.mcp.companion manifest > blast-radius-manifest.json
uvx --from aegis-mcp-gateway==1.0.0 aegis-mcp-scan \
  --manifest blast-radius-manifest.json --fail-on high
```

**Rollout: monitor -> replay -> enforce**:

1. **Monitor**. Wrap with `examples/policies/aegis-companion-dev.yaml`,
   `--environment staging` (or `dev`), and `AEGIS_POLICY_MODE=monitor`. Calls
   are audited with `would_block` and never blocked.
2. **Replay**. Point the Aegis-MCP HTTP gateway at the same `AEGIS_DB_PATH`
   ledger, then `POST /api/v1/policies/replay` with
   `{"policy_yaml": "<candidate>", "server_name": "blast-radius-iac"}` and
   `X-API-Key: ${AEGIS_API_KEY}`. Continue only when `newly_blocked_count` is
   `0` for legitimate traffic. Replay evaluates each entry in its recorded
   environment.
3. **Enforce**. Switch to `AEGIS_POLICY_MODE=enforce`, then promote to
   `aegis-companion-prod.yaml` with `--environment prod` and
   `AEGIS_SIGNING_KEY_PATH` set.

Verify everything offline before deploying. None of these commands needs
Aegis-MCP installed:

```bash
uv run python -m app.mcp.companion verify-policy \
  plugins/blast-radius-iac/examples/policies/aegis-companion-prod.yaml --environment prod
uv run python -m app.mcp.companion verify-policy \
  plugins/blast-radius-iac/examples/policies/aegis-companion-dev.yaml --environment staging
uv run python -m app.mcp.companion audit-tools
```
