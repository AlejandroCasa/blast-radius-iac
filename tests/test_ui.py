"""UI contract tests for the interactive blast-radius SVG cockpit shell."""

import re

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
    "/static/js/app.js",
)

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
    for tab in ("paths", "node", "finops"):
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
    for option in ("auto", "terraform_json", "kubernetes_yaml"):
        assert f'value="{option}"' in html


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
    modules = ("./api.js", "./dom.js", "./graph.js", "./inspector.js", "./export.js")
    for module in modules:
        assert f'from "{module}"' in source


def test_api_module_targets_versioned_endpoints() -> None:
    source = client.get("/static/js/api.js").text
    for endpoint in ("/health", "/api/v1/scenarios", "/api/v1/analyze", "/simulate/"):
        assert endpoint in source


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


def test_rendering_never_uses_inner_html() -> None:
    """Custom payload labels must never be parsed as HTML (XSS guard)."""
    for asset in JS_MODULES:
        source = client.get(asset).text
        assert "innerHTML" not in source
        assert "insertAdjacentHTML" not in source
