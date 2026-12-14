"""UI contract tests for the interactive blast-radius SVG cockpit shell."""

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

# Superset of the guard's zero-emoji ranges (built from code points so this file
# stays pure ASCII): mahjong..symbols & pictographs ext-A (incl. flags), misc
# symbols + dingbats, misc symbols & arrows, and the VS16 emoji presentation.
EMOJI_RANGES: tuple[tuple[int, int], ...] = (
    (0x1F000, 0x1FAFF),
    (0x2600, 0x27BF),
    (0x2B00, 0x2BFF),
    (0xFE0F, 0xFE0F),
)
EMOJI_PATTERN = re.compile(
    "[" + "".join(f"{chr(low)}-{chr(high)}" for low, high in EMOJI_RANGES) + "]"
)

CSS_ASSETS: tuple[str, ...] = (
    "/static/css/tokens.css",
    "/static/css/cockpit.css",
)

JS_MODULES: tuple[str, ...] = (
    "/static/js/api.js",
    "/static/js/dom.js",
    "/static/js/graph.js",
    "/static/js/inspector.js",
    "/static/js/export.js",
    "/static/js/diff.js",
    "/static/js/whatif.js",
    "/static/js/cross_layer.js",
    "/static/js/app.js",
)

STATIC_JS_DIR = Path(__file__).resolve().parent.parent / "app" / "static" / "js"

STATIC_ASSETS: tuple[str, ...] = CSS_ASSETS + JS_MODULES

SVG_NAMESPACE = "http://www.w3.org/2000/svg"


def _cockpit_html() -> str:
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    return response.text


def test_cockpit_renders_header_switcher_and_actions() -> None:
    html = _cockpit_html()
    assert "<!DOCTYPE html>" in html
    assert 'role="banner"' in html
    assert "ZERO-TRUST IAC SIMULATOR" in html
    assert "BlastRadius-IaC" in html
    assert 'id="health-pill"' in html
    assert 'id="scenario-switcher"' in html
    for button_id in ("btn-analyze", "btn-export-svg", "btn-export-png"):
        assert f'id="{button_id}"' in html


def test_cockpit_renders_kpi_strip() -> None:
    html = _cockpit_html()
    assert 'id="kpi-strip"' in html
    for label in (
        "BLAST RADIUS SCORE",
        "ATTACK PATHS",
        "MONTHLY FINOPS EST.",
        "POTENTIAL SAVINGS",
    ):
        assert label in html
    assert 'role="meter"' in html


def test_cockpit_renders_graph_stage_toolbar_and_legend() -> None:
    html = _cockpit_html()
    assert 'id="graph-canvas"' in html
    for action in ("zoom-in", "zoom-out", "reset", "toggle-paths", "clear"):
        assert f'data-action="{action}"' in html
    for legend in ("Public Exposure", "Critical Attack Vector", "Blast Impact"):
        assert legend in html


def test_cockpit_renders_inspector_tabs_and_remediation() -> None:
    html = _cockpit_html()
    assert 'role="tablist"' in html
    for tab in ("paths", "node", "finops", "diff"):
        assert f'id="tab-{tab}"' in html
        assert f'id="panel-{tab}"' in html
    for fmt in ("terraform", "rego", "k8s"):
        assert f'data-remediation="{fmt}"' in html
    assert 'id="btn-copy-patch"' in html


def test_cockpit_renders_custom_analyze_modal() -> None:
    html = _cockpit_html()
    assert '<dialog class="modal" id="analyze-modal"' in html
    assert 'id="analyze-form"' in html
    assert 'id="analyze-payload"' in html
    assert 'id="analyze-name"' in html
    assert 'id="analyze-error"' in html
    assert 'id="analyze-save-snapshot"' in html
    for option in (
        "auto",
        "terraform_json",
        "terraform_hcl",
        "kubernetes_yaml",
        "hybrid",
    ):
        assert f'value="{option}"' in html
    assert "Terraform HCL (.tf)" in html
    assert "Hybrid JSON envelope" in html


def test_cockpit_renders_compare_pr_button_banner_and_tab() -> None:
    html = _cockpit_html()
    assert re.search(r'id="btn-compare"[^>]*aria-haspopup="dialog"', html)
    assert re.search(r'id="diff-banner"[^>]*\shidden', html)
    for hook in ("diff-banner-body", "btn-exit-diff", "diff-detail"):
        assert f'id="{hook}"' in html
    assert re.search(r'id="tab-diff"[^>]*aria-controls="panel-diff"', html)
    assert re.search(r'id="panel-diff"[^>]*\shidden', html)
    for legend in ("Closed Attack Path", "New Attack Path", "Added / Removed Resource"):
        assert legend in html


def test_cockpit_renders_diff_modal() -> None:
    html = _cockpit_html()
    assert '<dialog class="modal modal-wide" id="diff-modal"' in html
    assert 'aria-labelledby="diff-title"' in html
    for hook in (
        "diff-form",
        "btn-diff-sample",
        "btn-diff-close",
        "btn-diff-cancel",
        "btn-diff-submit",
        "diff-inline-fields",
        "diff-snapshot-fields",
        "diff-base-snapshot",
        "diff-head-snapshot",
    ):
        assert f'id="{hook}"' in html
    for side in ("base", "head"):
        for field in ("format", "name", "payload"):
            assert f'id="diff-{side}-{field}"' in html
    assert re.search(r'id="diff-error"[^>]*role="alert"[^>]*hidden', html)
    for mode in ("inline", "snapshots"):
        assert f'data-diff-mode="{mode}"' in html
    assert html.count('value="terraform_hcl"') == 3
    assert html.count('value="hybrid"') == 3


def test_cockpit_loads_module_entrypoint_without_inline_scripts() -> None:
    html = _cockpit_html()
    assert '<script type="module" src="/static/js/app.js"></script>' in html
    script_tags = re.findall(r"<script\b[^>]*>", html)
    assert script_tags
    assert all("src=" in tag for tag in script_tags)
    assert not re.search(r"\son[a-z]+=", html)
    for stylesheet in CSS_ASSETS:
        assert f'href="{stylesheet}"' in html


def test_emoji_pattern_detects_pictographs_and_dingbats() -> None:
    for code_point in (0x1F525, 0x1F6A8, 0x2705, 0x26A0, 0x2B50):
        assert EMOJI_PATTERN.search(f"label {chr(code_point)}") is not None
    assert EMOJI_PATTERN.search("BlastRadius-IaC -> $1,234.56 / mo") is None


def test_cockpit_html_has_zero_emojis() -> None:
    assert EMOJI_PATTERN.search(_cockpit_html()) is None


@pytest.mark.parametrize("asset", STATIC_ASSETS)
def test_static_asset_served_without_emojis(asset: str) -> None:
    response = client.get(asset)
    assert response.status_code == 200
    assert response.text.strip()
    assert EMOJI_PATTERN.search(response.text) is None


@pytest.mark.parametrize("asset", STATIC_ASSETS)
def test_static_asset_is_offline_first(asset: str) -> None:
    """No CDN, remote font, or external runtime dependency in any UI asset."""
    text = client.get(asset).text.replace(SVG_NAMESPACE, "")
    assert "http://" not in text
    assert "https://" not in text
    assert "@import" not in text
    assert "//cdn" not in text


@pytest.mark.parametrize("asset", CSS_ASSETS)
def test_css_assets_served_as_css(asset: str) -> None:
    assert client.get(asset).headers["content-type"].startswith("text/css")


@pytest.mark.parametrize("asset", JS_MODULES)
def test_js_modules_served_as_javascript(asset: str) -> None:
    assert "javascript" in client.get(asset).headers["content-type"]


def test_app_module_wires_cockpit_modules() -> None:
    source = client.get("/static/js/app.js").text
    modules = (
        "./api.js",
        "./dom.js",
        "./graph.js",
        "./inspector.js",
        "./export.js",
        "./diff.js",
        "./whatif.js",
        "./cross_layer.js",
    )
    for module in modules:
        assert f'from "{module}"' in source
    for hook in (
        "btn-compare",
        "diff-modal",
        "btn-exit-diff",
        "btn-diff-sample",
        "analyze-save-snapshot",
        "diff-error",
    ):
        assert f'"{hook}"' in source
    assert "Escape" in source


def test_api_module_targets_versioned_endpoints() -> None:
    source = client.get("/static/js/api.js").text
    for endpoint in (
        "/health",
        "/api/v1/scenarios",
        "/api/v1/analyze",
        "/simulate/",
        "/api/v1/snapshots",
        "/api/v1/diff",
        "/api/v1/diff/sample",
    ):
        assert endpoint in source
    for helper in (
        "fetchSnapshots",
        "createSnapshot",
        "diffSnapshots",
        "diffPayloads",
        "fetchDiffSample",
    ):
        assert f"export function {helper}" in source


def test_diff_module_builds_merged_graph_and_panels() -> None:
    source = client.get("/static/js/diff.js").text
    assert "export function buildMergedDiffGraph" in source
    assert "export function renderDiffBanner" in source
    assert "export function renderDiffPanel" in source
    for state in ('"added"', '"removed"', '"changed"', '"unchanged"'):
        assert state in source
    for section in (
        "Newly Introduced Attack Paths",
        "Resolved / Closed Attack Paths",
        "Persisting Attack Paths",
        "Node Deltas",
    ):
        assert section in source
    assert 'from "./dom.js"' in source


def test_inspector_module_roves_across_four_tabs() -> None:
    source = client.get("/static/js/inspector.js").text
    assert 'const TABS = ["paths", "node", "finops", "diff"];' in source


def test_graph_module_supports_pr_diff_highlights() -> None:
    source = client.get("/static/js/graph.js").text
    for marker in ("br-arrow-resolved", "br-arrow-introduced", "#22c55e"):
        assert marker in source
    for diff_class in (
        "diff-resolved",
        "diff-introduced",
        "diff-persisting",
        "diff-${",
    ):
        assert diff_class in source
    for state in ('"added"', '"removed"', '"changed"'):
        assert state in source
    assert "diffPath" in source
    assert "highlight({ path = null, blast = null" in source


def test_scenario_switcher_fits_six_pills_without_clipping() -> None:
    cockpit = client.get("/static/css/cockpit.css").text
    switcher = cockpit.split(".scenario-switcher {", 1)[1].split("}", 1)[0]
    assert "justify-content: flex-start;" in switcher
    assert "overflow-x: auto;" in switcher
    assert "scrollbar-width: none" not in switcher
    assert (
        ".scenario-switcher > :first-child {\n  margin-inline-start: auto;" in cockpit
    )
    assert ".scenario-switcher > :last-child {\n  margin-inline-end: auto;" in cockpit
    pill = cockpit.split(".scenario-pill {", 1)[1].split("}", 1)[0]
    assert "flex: 1 1 0;" in pill
    assert "min-width: 148px;" in pill
    meta = cockpit.split(".scenario-pill-meta {", 1)[1].split("}", 1)[0]
    assert "text-overflow: ellipsis;" in meta
    response = client.get("/api/v1/scenarios")
    assert len(response.json()) == 6


def test_css_defines_green_diff_tokens_and_scoped_graph_rules() -> None:
    tokens = client.get("/static/css/tokens.css").text
    assert "--signal-green: #22c55e;" in tokens
    assert "--signal-green-soft: rgba(34, 197, 94, 0.16);" in tokens
    assert "--signal-coral: #ff3366;" in tokens
    cockpit = client.get("/static/css/cockpit.css").text
    for selector in (
        ".graph-svg .node.diff-added",
        ".graph-svg .node.diff-removed",
        ".graph-svg .node.diff-changed",
        ".graph-svg .edge.diff-resolved",
        ".graph-svg .edge.diff-introduced",
        ".graph-svg .edge.diff-persisting",
        ".diff-banner",
        ".diff-verdict.is-improved",
        ".diff-verdict.is-regressed",
        ".diff-verdict.is-unchanged",
    ):
        assert selector in cockpit
    assert "url(#br-arrow-resolved)" in cockpit
    assert "url(#br-arrow-introduced)" in cockpit


def test_js_module_set_matches_static_directory() -> None:
    on_disk = {f"/static/js/{path.name}" for path in STATIC_JS_DIR.glob("*.js")}
    assert on_disk == set(JS_MODULES)


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js not installed")
@pytest.mark.parametrize("asset", JS_MODULES)
def test_js_module_syntax_is_valid(asset: str, tmp_path: Path) -> None:
    """Parse every ES module with Node (``.mjs`` forces module semantics)."""
    node = shutil.which("node")
    assert node is not None
    module = tmp_path / f"{Path(asset).stem}.mjs"
    module.write_text((STATIC_JS_DIR / Path(asset).name).read_text("utf-8"), "utf-8")
    completed = subprocess.run(  # noqa: S603 - fixed argv, local file
        [node, "--check", str(module)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


def test_graph_module_defines_security_bands_and_highlights() -> None:
    source = client.get("/static/js/graph.js").text
    for band in ("INGRESS / PUBLIC", "COMPUTE / WORKLOAD", "IAM / RBAC"):
        assert band in source
    for state_class in ("on-path", "blast-origin", "blast-hit", "blast-edge"):
        assert state_class in source


def test_export_module_supports_svg_and_2x_png() -> None:
    source = client.get("/static/js/export.js").text
    assert "export function exportSvg" in source
    assert "export async function exportPng" in source
    assert "PNG_SCALE = 2" in source
    assert "blastradius-" in source


def test_cockpit_renders_whatif_simulator_inside_paths_panel() -> None:
    html = _cockpit_html()
    panel = re.search(
        r'<section class="panel" role="tabpanel" id="panel-paths".*?id="path-list"',
        html,
        re.DOTALL,
    )
    assert panel is not None, "What-If simulator must sit above the path list"
    block = panel.group(0)
    assert re.search(r'id="whatif-panel"[^>]*aria-labelledby="whatif-title"', block)
    assert re.search(r'id="whatif-panel"[^>]*\shidden', block)
    for hook in ("whatif-title", "whatif-summary", "whatif-toggles"):
        assert f'id="{hook}"' in block
    assert re.search(r'id="btn-whatif-reset"[^>]*\shidden', block)
    assert re.search(r'id="whatif-summary"[^>]*aria-live="polite"', block)
    assert "What-If Remediation Simulator" in block


def test_whatif_module_renders_switches_and_guards_stale_responses() -> None:
    source = client.get("/static/js/whatif.js").text
    assert "export class WhatIfPanel" in source
    assert 'from "./api.js"' in source
    assert 'from "./dom.js"' in source
    assert 'role: "switch"' in source
    assert '"aria-checked"' in source
    for badge in ('"SECURITY"', '"FINOPS"'):
        assert badge in source
    for label in ('"Score"', '"Paths"', '"Savings"', "-> "):
        assert label in source
    assert "WHATIF_DEBOUNCE_MS" in source
    assert "setTimeout" in source and "clearTimeout" in source
    assert "AbortController" in source
    assert "sequence === this.sequence" in source
    assert "generation !== this.generation" in source
    for hook in ("#whatif-toggles", "#whatif-summary", "#btn-whatif-reset"):
        assert f'"{hook}"' in source


def test_app_module_wires_whatif_simulation_and_resets() -> None:
    source = client.get("/static/js/app.js").text
    assert 'from "./whatif.js"' in source
    assert '"whatif-panel"' in source
    assert "function applySimulation" in source
    assert "graph.render(result, { preserveView: true })" in source
    assert "whatIf.load(" in source
    assert "whatIf.disable()" in source
    assert "renderKpis(result, response)" in source


def test_api_module_exposes_whatif_helpers() -> None:
    source = client.get("/static/js/api.js").text
    assert "/api/v1/whatif" in source
    assert "/whatif`" in source
    assert "export function runWhatIf" in source
    assert "export function fetchWhatIfCatalog" in source
    assert "active_toggles" in source


def test_graph_module_marks_remediated_nodes_and_preserves_view() -> None:
    source = client.get("/static/js/graph.js").text
    assert "whatif-fixed" in source
    assert "whatif_applied" in source
    assert "render(result, { preserveView = false } = {})" in source
    cockpit = client.get("/static/css/cockpit.css").text
    for selector in (
        '.whatif-switch[aria-checked="true"]',
        ".whatif-badge.is-security",
        ".whatif-badge.is-finops",
        ".whatif-stat-value.is-good",
        ".graph-svg .node.whatif-fixed .node-halo",
    ):
        assert selector in cockpit


def test_toolbar_adds_identity_pivot_toggle_and_keeps_existing_actions() -> None:
    html = _cockpit_html()
    toolbar = re.search(r'<div class="toolbar".*?</div>', html, re.DOTALL)
    assert toolbar is not None
    block = toolbar.group(0)
    for action in (
        "zoom-in",
        "zoom-out",
        "reset",
        "toggle-paths",
        "toggle-pivots",
        "clear",
    ):
        assert f'data-action="{action}"' in block
    button = re.search(r'<button[^>]*id="btn-toggle-pivots"[^>]*>', block)
    assert button is not None
    tag = button.group(0)
    assert 'data-action="toggle-pivots"' in tag
    assert 'aria-pressed="false"' in tag
    assert re.search(r"\sdisabled\b", tag), "neutral state until pivots exist"
    assert "Identity Pivots" in block
    assert html.count('class="legend-item legend-pivot" hidden') == 2


def test_cockpit_renders_cross_layer_panel_inside_paths_panel() -> None:
    html = _cockpit_html()
    panel = re.search(
        r'<section class="panel" role="tabpanel" id="panel-paths".*?id="path-list"',
        html,
        re.DOTALL,
    )
    assert panel is not None
    block = panel.group(0)
    assert re.search(
        r'id="cross-layer-panel"[^>]*aria-labelledby="cross-layer-title"', block
    )
    assert re.search(r'id="cross-layer-panel"[^>]*\shidden', block)
    for hook in ("cross-layer-title", "cross-layer-count", "cross-layer-list"):
        assert f'id="{hook}"' in block
    assert "Cross-Layer Identity Pivot Chains" in block


def test_analyze_modal_offers_hybrid_irsa_sample() -> None:
    html = _cockpit_html()
    modal = re.search(
        r'<dialog class="modal" id="analyze-modal".*?</dialog>', html, re.DOTALL
    )
    assert modal is not None
    block = modal.group(0)
    assert re.search(r'<button type="button"[^>]*id="btn-hybrid-sample"', block)
    assert "Load Hybrid IRSA Sample" in block
    source = client.get("/static/js/app.js").text
    for snippet in (
        '"btn-hybrid-sample"',
        "fetchHybridSample()",
        "sample.envelope_payload",
        '$("analyze-format").value = "hybrid"',
        "state.customSource = { payload, format: request.format, scenarioName }",
    ):
        assert snippet in source


def test_api_module_exposes_hybrid_sample_helper() -> None:
    source = client.get("/static/js/api.js").text
    assert "export function fetchHybridSample" in source
    assert "/api/v1/hybrid/sample" in source


def test_cross_layer_module_models_chains_and_renders_views() -> None:
    source = client.get("/static/js/cross_layer.js").text
    assert 'from "./dom.js"' in source
    for export in (
        "export function isIdentityPivot",
        "export function isPivotBridge",
        "export function layerLabel",
        "export function crossLayerChains",
        "export function pivotHighlight",
        "export function segmentChain",
        "export function renderCrossLayerPanel",
        "export function pivotCallout",
    ):
        assert export in source
    assert "identity_pivot === true" in source
    assert 'relation !== "assumes"' in source
    for key in (
        '"irsa_role_arn"',
        '"irsa_subjects"',
        '"gcp_service_account"',
        '"azure_client_id"',
    ):
        assert key in source
    for text in (
        '"IDENTITY PIVOT"',
        '"PIVOT"',
        '"K8S LAYER"',
        '"IDENTITY PIVOT BRIDGE"',
        '"CLOUD TARGETS"',
        '"K8S"',
        '"AWS"',
        '"CLOUD"',
    ):
        assert text in source


def test_graph_module_renders_identity_pivots_and_bridges() -> None:
    source = client.get("/static/js/graph.js").text
    assert 'from "./cross_layer.js"' in source
    assert "br-arrow-pivot" in source
    for hook in (
        '"is-pivot"',
        '"is-pivot-bridge"',
        "node-pivot-ring",
        "node-pivot-badge",
        '"PIVOT"',
        "pivotChain = null",
        "applyPivotChain",
        "focusNode(nodeId)",
    ):
        assert hook in source
    for state_class in ('"pivot-chain"', '"pivot-node"', '"pivot-bridge"'):
        assert state_class in source


def test_inspector_and_app_wire_pivot_views() -> None:
    inspector = client.get("/static/js/inspector.js").text
    assert 'from "./cross_layer.js"' in inspector
    assert "pivotCallout(node, this.result, impact)" in inspector
    for hook in ("cross-layer-panel", "cross-layer-list", "cross-layer-count"):
        assert f'"{hook}"' in inspector
    source = client.get("/static/js/app.js").text
    for snippet in (
        '"toggle-pivots": () => togglePivots()',
        '"btn-toggle-pivots"',
        "crossLayerChains(state.result)",
        "pivotChain: pivotHighlight(",
        "function selectChain",
        "function focusPivot",
        "graph.focusNode(nodeId)",
    ):
        assert snippet in source


CROSS_LAYER_HARNESS = """
import { readFileSync } from "node:fs";
import {
  crossLayerChains, layerLabel, pivotHighlight, segmentChain,
} from "./cross_layer.js";

const result = JSON.parse(readFileSync(process.argv[2], "utf-8"));
const chains = crossLayerChains(result);
const fallback = crossLayerChains({ ...result, attack_paths: [] });
const index = new Map(result.nodes.map((node) => [node.id, node]));
console.log(JSON.stringify({
  chains: chains.map((chain) => ({ ...chain, segments: segmentChain(chain) })),
  fallback: fallback.map((chain) => chain.nodes),
  highlight: pivotHighlight(chains.slice(0, 1)),
  labels: Object.fromEntries(chains.flatMap((c) => c.pivots).map(
    (id) => [id, layerLabel(index.get(id))],
  )),
  empty: crossLayerChains(null).length,
}));
"""


def _run_cross_layer_harness(tmp_path: Path) -> dict[str, Any]:
    node = shutil.which("node")
    assert node is not None
    for name in ("cross_layer.js", "dom.js"):
        (tmp_path / name).write_text((STATIC_JS_DIR / name).read_text("utf-8"), "utf-8")
    (tmp_path / "package.json").write_text('{"type": "module"}', "utf-8")
    (tmp_path / "harness.js").write_text(CROSS_LAYER_HARNESS, "utf-8")
    sample = client.get("/api/v1/hybrid/sample").json()
    analysis = client.post(
        "/api/v1/analyze",
        json={"format": "hybrid", "payload": sample["envelope_payload"]},
    )
    assert analysis.status_code == 200
    (tmp_path / "result.json").write_text(analysis.text, "utf-8")
    completed = subprocess.run(  # noqa: S603 - fixed argv, local files
        [node, str(tmp_path / "harness.js"), str(tmp_path / "result.json")],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    output: dict[str, Any] = json.loads(completed.stdout)
    return output


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js not installed")
def test_cross_layer_chains_segment_hybrid_sample(tmp_path: Path) -> None:
    """Run the real ES module under Node against the hybrid IRSA sample."""
    output = _run_cross_layer_harness(tmp_path)
    sa = "k8s:serviceaccount:checkout:orders-api"
    role = "aws_iam_role.orders_irsa"
    chains = output["chains"]
    assert len(chains) == 5
    orders = [c for c in chains if sa in c["nodes"]]
    assert len(orders) == 3
    for chain in orders:
        assert chain["pivots"] == [sa, role]
        assert chain["bridges"] == [f"{sa}->{role}"]
        assert chain["kinds"] == ["IRSA"]
        assert chain["pathId"] == chain["id"]
        segments = chain["segments"]
        assert segments["k8s"][0] == "k8s:ingress:checkout:checkout-public"
        assert all(node.startswith("k8s:") for node in segments["k8s"])
        assert segments["bridge"] == [sa, role]
        assert all(not node.startswith("k8s:") for node in segments["cloud"])
    targets = {chain["nodes"][-1] for chain in orders}
    assert targets == {
        "aws_s3_bucket.invoices",
        "aws_db_instance.orders",
        "aws_secretsmanager_secret.orders_db",
    }
    assert output["labels"][sa] == "K8S"
    assert output["labels"][role] == "AWS"
    assert sorted(output["fallback"]) == [
        ["k8s:serviceaccount:analytics:report-runner", "aws_iam_role.analytics_batch"],
        [sa, role],
    ]
    highlight = output["highlight"][0]
    assert set(highlight) == {"nodes", "edges", "pivots", "bridges"}
    assert output["empty"] == 0


def test_css_styles_identity_pivots() -> None:
    tokens = client.get("/static/css/tokens.css").text
    for token in ("--signal-pivot:", "--layer-k8s:", "--layer-cloud:"):
        assert token in tokens
    cockpit = client.get("/static/css/cockpit.css").text
    for selector in (
        ".graph-svg .node.is-pivot .node-halo",
        ".graph-svg .node-pivot-ring",
        ".graph-svg .node-pivot-badge-bg",
        ".graph-svg .node-pivot-layer.is-k8s",
        ".graph-svg .node-pivot-layer.is-cloud",
        ".graph-svg .edge.is-pivot-bridge .edge-line",
        ".graph-svg .edge.pivot-bridge .edge-line",
        ".graph-svg .edge.pivot-chain .edge-line",
        ".graph-svg .node.pivot-node .node-card",
        '.tool-pivot[aria-pressed="true"]',
        ".cross-layer",
        ".xl-card",
        ".xl-pivot-chip",
        ".xl-segment.is-bridge",
        ".pivot-callout",
        ".swatch-pivot",
    ):
        assert selector in cockpit
    assert "url(#br-arrow-pivot)" in cockpit


def test_rendering_never_uses_inner_html() -> None:
    """Custom payload labels must never be parsed as HTML (XSS guard)."""
    for asset in JS_MODULES:
        source = client.get(asset).text
        assert "innerHTML" not in source
        assert "insertAdjacentHTML" not in source


def test_cockpit_renders_export_pr_brief_button() -> None:
    html = _cockpit_html()
    match = re.search(
        r'<button type="button" class="btn" id="btn-export-brief"[^>]*>(.*?)</button>',
        html,
        re.DOTALL,
    )
    assert match is not None
    body = match.group(1)
    assert '<svg class="icon" viewBox="0 0 16 16" aria-hidden="true">' in body
    assert "Export PR Brief" in body
    assert not EMOJI_PATTERN.search(body)
    assert html.index('id="btn-export-png"') < html.index('id="btn-export-brief"')


def test_api_module_exposes_brief_export() -> None:
    source = client.get("/static/js/api.js").text
    assert "export function exportBrief" in source
    assert '"/api/v1/brief"' in source
    for field in ("scenario_id", "base_snapshot_id", "base_payload", "svg_markup"):
        assert field in source


def test_export_module_downloads_markdown_brief() -> None:
    source = client.get("/static/js/export.js").text
    assert "export function briefSvgMarkup" in source
    assert "buildStandaloneSvg(graph, meta)" in source
    assert "export function downloadBrief" in source
    assert "text/markdown" in source
    assert "-brief.md" in source


def test_app_module_wires_pr_brief_export() -> None:
    source = client.get("/static/js/app.js").text
    assert '$("btn-export-brief").addEventListener("click", runBriefExport)' in source
    assert "exportBrief(source, svgMarkup)" in source
    assert "briefSvgMarkup(graph, exportMeta())" in source
    assert "downloadBrief(" in source
    assert "enterDiffMode(response, request.source)" in source
