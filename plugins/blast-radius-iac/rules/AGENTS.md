# BlastRadius-IaC Pre-Deploy Guardrail Operating Rules

Apply these non-negotiable security and FinOps controls whenever this plugin is active:

1. **100% Offline & Zero-Cost (`$0/mo`)**: Never invoke live cloud APIs, provision billable resources, or execute `terraform apply`, `tofu apply`, or `pulumi up`. Run all blast-radius, attack-path, and FinOps simulations strictly offline.
2. **Enforce Pre-Deploy CI Gates**: Run `blast-radius check` with `--fail-on-critical-path`, `--max-blast-score`, and `--max-finops-delta` before approving infrastructure pull requests. Block deployments when unreviewed critical attack paths or FinOps spikes are introduced.
3. **Verify Policy-as-Code with Conftest**: Export deterministic Rego v1 bundles (`blast-radius export-rego`) and validate plans and manifests with `conftest test` before merge.
4. **Wrap MCP Access Behind Aegis-MCP**: In shared or production agent hosts, run `blast-radius-iac` read-only MCP tools behind `Aegis-MCP` (`app.stdio_wrap` with `examples/policies/aegis-companion-prod.yaml`, `AEGIS_POLICY_MODE=enforce`, and `AEGIS_SIGNING_KEY_PATH`).
5. **Preserve Read-Only Snapshot Integrity**: Use `--db-path` solely as a read-only snapshot store for `diff_plans` and never mutate or fabricate audit/snapshot records.
