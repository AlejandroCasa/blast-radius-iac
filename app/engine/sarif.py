"""Deterministic, offline SARIF 2.1.0 exporter for BlastRadius-IaC analyses.

Every attack path becomes one SARIF ``result`` whose ``ruleId`` is declared in
``tool.driver.rules`` (one rule per path severity, sorted by id). Results carry
the ordered hop chain as ``codeFlows`` and a stable ``partialFingerprints``
entry (SHA-256 of the canonical node sequence) so GitHub Code Scanning
de-duplicates the same path across commits even when ``AP-NN`` ids shift.

The output contains no timestamps, absolute host paths (for artifacts inside
the working directory), or other non-deterministic data: identical inputs
always render byte-identical JSON.
"""

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from app import __version__
from app.engine.diff import path_key
from app.engine.gates import GATE_MAX_FINOPS_DELTA, GateOutcome, gates_passed
from app.schemas import AnalysisResult, AttackPath, GraphDiffResult, PathSeverity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "BlastRadius-IaC"
FINGERPRINT_KEY = "blastRadiusPathHash"
FINOPS_RULE_ID = "BR-FINOPS-DELTA"

SarifObject = dict[str, Any]


def _rule(
    rule_id: str, name: str, level: str, security_severity: str, text: str
) -> SarifObject:
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": text},
        "fullDescription": {"text": text},
        "help": {
            "text": "Review the remediation_terraform, remediation_opa_rego, and "
            "remediation_k8s properties on each result to break the chain."
        },
        "defaultConfiguration": {"level": level},
        "properties": {
            "tags": ["security", "iac", "attack-path"],
            "security-severity": security_severity,
        },
    }


ATTACK_PATH_RULES: dict[PathSeverity, SarifObject] = {
    "critical": _rule(
        "BR-ATTACK-PATH-CRITICAL",
        "CriticalAttackPath",
        "error",
        "9.5",
        "Exposed entrypoint reaches a critical asset through an attack-vector chain.",
    ),
    "high": _rule(
        "BR-ATTACK-PATH-HIGH",
        "HighAttackPath",
        "error",
        "8.0",
        "Exposed entrypoint reaches a sensitive asset through an attack-vector chain.",
    ),
    "medium": _rule(
        "BR-ATTACK-PATH-MEDIUM",
        "MediumAttackPath",
        "warning",
        "5.5",
        "Exposed entrypoint reaches a sensitive asset with medium-severity hops.",
    ),
}

FINOPS_RULE: SarifObject = {
    "id": FINOPS_RULE_ID,
    "name": "FinOpsMonthlyCostDelta",
    "shortDescription": {"text": "Change increases estimated monthly cloud spend."},
    "fullDescription": {
        "text": "The head analysis costs more per month than the baseline analysis."
    },
    "help": {"text": "Review top_cost_drivers and optimization hints for the plan."},
    "defaultConfiguration": {"level": "warning"},
    "properties": {"tags": ["finops", "cost"]},
}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def normalize_artifact_uri(artifact_uri: str) -> str:
    """POSIX path relative to CWD when inside it, else an absolute ``file`` URI.

    Values that already carry a URI scheme (``scheme://``) are kept verbatim.
    """
    if "://" in artifact_uri:
        return artifact_uri
    resolved = Path(artifact_uri).resolve()
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return resolved.as_uri()


def path_fingerprint(path: AttackPath) -> str:
    """SHA-256 hex digest of the canonical (ordered) node sequence."""
    canonical = json.dumps(list(path_key(path)), separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _physical_location(uri: str) -> SarifObject:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": 1},
        }
    }


def _logical(node_id: str) -> SarifObject:
    return {"name": node_id, "fullyQualifiedName": node_id, "kind": "resource"}


def _code_flow(path: AttackPath, uri: str) -> SarifObject:
    last = len(path.nodes) - 1
    locations = [
        {
            "executionOrder": order,
            "location": {
                **_physical_location(uri),
                "logicalLocations": [_logical(node_id)],
                "message": {"text": f"hop {order}/{last}: {node_id}"},
            },
        }
        for order, node_id in enumerate(path.nodes)
    ]
    return {"threadFlows": [{"locations": locations}]}


def _new_path_keys(diff: GraphDiffResult | None) -> set[tuple[str, ...]] | None:
    if diff is None:
        return None
    return {path_key(path) for path in diff.new_attack_paths}


def _path_score(result: AnalysisResult, path: AttackPath) -> int:
    impact = result.blast_impacts.get(path.nodes[0])
    return result.blast_radius_score if impact is None else impact.blast_radius_score


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #


def _path_properties(result: AnalysisResult, path: AttackPath) -> SarifObject:
    return {
        "path_id": path.id,
        "severity": path.severity,
        "blast_radius_score": _path_score(result, path),
        "nodes": list(path.nodes),
        "remediation_terraform": path.remediation_terraform,
        "remediation_opa_rego": path.remediation_opa_rego,
        "remediation_k8s": path.remediation_k8s,
    }


def attack_path_result(
    result: AnalysisResult,
    path: AttackPath,
    uri: str,
    new_keys: set[tuple[str, ...]] | None,
) -> SarifObject:
    """One SARIF result for an attack path (``diff_state`` when diffed)."""
    rule = ATTACK_PATH_RULES[path.severity]
    hops = len(path.nodes) - 1
    entry, target = path.nodes[0], path.nodes[-1]
    sarif_result: SarifObject = {
        "ruleId": rule["id"],
        "level": rule["defaultConfiguration"]["level"],
        "message": {
            "text": f"[{path.id}] {path.title} ({hops} hop(s), {path.severity}): "
            f"{path.summary}"
        },
        "locations": [
            {
                **_physical_location(uri),
                "logicalLocations": [_logical(entry), _logical(target)],
            }
        ],
        "codeFlows": [_code_flow(path, uri)],
        "partialFingerprints": {FINGERPRINT_KEY: path_fingerprint(path)},
        "properties": _path_properties(result, path),
    }
    if new_keys is not None:
        is_new = path_key(path) in new_keys
        sarif_result["baselineState"] = "new" if is_new else "unchanged"
        sarif_result["properties"]["diff_state"] = "new" if is_new else "persisting"
    return sarif_result


def _finops_gate_failed(gates: Sequence[GateOutcome]) -> bool:
    return any(g.gate == GATE_MAX_FINOPS_DELTA and not g.passed for g in gates)


def finops_result(
    diff: GraphDiffResult | None, uri: str, gates: Sequence[GateOutcome]
) -> SarifObject | None:
    """A ``BR-FINOPS-DELTA`` result when spend rises or the FinOps gate fails."""
    if diff is None:
        return None
    failed = _finops_gate_failed(gates)
    if diff.finops_delta_usd <= 0 and not failed:
        return None
    delta = diff.finops_delta_usd
    digest = hashlib.sha256(f"{FINOPS_RULE_ID}\n{uri}".encode()).hexdigest()
    return {
        "ruleId": FINOPS_RULE_ID,
        "level": "error" if failed else "warning",
        "message": {
            "text": f"Estimated monthly cost changes by {delta:+.2f} USD "
            f"({diff.base_monthly_cost_usd:.2f} -> "
            f"{diff.head_monthly_cost_usd:.2f} USD)."
        },
        "locations": [_physical_location(uri)],
        "partialFingerprints": {FINGERPRINT_KEY: digest},
        "properties": {
            "finops_delta_usd": delta,
            "base_monthly_cost_usd": diff.base_monthly_cost_usd,
            "head_monthly_cost_usd": diff.head_monthly_cost_usd,
            "gate_failed": failed,
        },
    }


# --------------------------------------------------------------------------- #
# Run assembly
# --------------------------------------------------------------------------- #


def _rules_for(results: list[SarifObject]) -> list[SarifObject]:
    used = {res["ruleId"] for res in results}
    catalog = [*ATTACK_PATH_RULES.values(), FINOPS_RULE]
    return sorted((r for r in catalog if r["id"] in used), key=lambda r: r["id"])


def _index_rules(results: list[SarifObject], rules: list[SarifObject]) -> None:
    positions = {rule["id"]: index for index, rule in enumerate(rules)}
    for res in results:
        res["ruleIndex"] = positions[res["ruleId"]]


def _invocation(gates: Sequence[GateOutcome]) -> SarifObject:
    passed = gates_passed(list(gates))
    return {
        "executionSuccessful": True,
        "exitCode": 0 if passed else 1,
        "properties": {
            "gates_passed": passed,
            "gates": [
                {"gate": g.gate, "passed": g.passed, "detail": g.detail} for g in gates
            ],
        },
    }


def _run_properties(
    result: AnalysisResult, diff: GraphDiffResult | None
) -> SarifObject:
    properties: SarifObject = {
        "scenario_name": result.scenario_name,
        "source_format": result.source_format,
        "blast_radius_score": result.blast_radius_score,
        "attack_path_count": len(result.attack_paths),
        "findings_count": result.findings_count,
        "total_monthly_cost_usd": result.finops.total_monthly_cost_usd,
    }
    if diff is not None:
        properties["diff"] = {
            "status": diff.status,
            "blast_radius_delta": diff.blast_radius_delta,
            "finops_delta_usd": diff.finops_delta_usd,
            "new_attack_paths": len(diff.new_attack_paths),
            "resolved_attack_paths": len(diff.resolved_attack_paths),
            "persisting_attack_paths": len(diff.persisting_attack_paths),
        }
    return properties


def build_sarif_log(
    result: AnalysisResult,
    artifact_uri: str,
    diff: GraphDiffResult | None = None,
    tool_version: str = __version__,
    gates: Sequence[GateOutcome] = (),
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log for ``result`` (optionally diffed and gated)."""
    uri = normalize_artifact_uri(artifact_uri)
    new_keys = _new_path_keys(diff)
    results = [
        attack_path_result(result, p, uri, new_keys) for p in result.attack_paths
    ]
    finops = finops_result(diff, uri, gates)
    if finops is not None:
        results.append(finops)
    rules = _rules_for(results)
    _index_rules(results, rules)
    driver = {
        "name": TOOL_NAME,
        "version": tool_version,
        "semanticVersion": tool_version,
        "rules": rules,
    }
    run: SarifObject = {
        "tool": {"driver": driver},
        "invocations": [_invocation(gates)],
        "results": results,
        "properties": _run_properties(result, diff),
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def render_sarif_json(
    result: AnalysisResult,
    artifact_uri: str,
    diff: GraphDiffResult | None = None,
    tool_version: str = __version__,
    gates: Sequence[GateOutcome] = (),
) -> str:
    """Serialize :func:`build_sarif_log` as stable, sorted, indented JSON."""
    log = build_sarif_log(result, artifact_uri, diff, tool_version, gates)
    return json.dumps(log, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
