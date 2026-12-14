"""Headless Chromium smoke suite for the PR diff cockpit UX.

Exercises the real browser flow against an isolated loopback ``uvicorn``:
``Compare PR -> Load Sample PR``, attack-path highlight switching, and the
SVG / PNG (2x) exports.

Opt-in only: set ``BLAST_REQUIRE_E2E=1`` (``make test-e2e``) so the default
``pytest`` / ``make check`` / stop-gate run stays fast and browser-free.
"""

import os
import re
import socket
import struct
import subprocess  # nosec B404 - spawns a local loopback uvicorn under test
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest
from playwright.sync_api import (
    Browser,
    ConsoleMessage,
    Download,
    Locator,
    Page,
    expect,
    sync_playwright,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("BLAST_REQUIRE_E2E") != "1",
    reason="live Chromium smoke suite; run `make test-e2e` (BLAST_REQUIRE_E2E=1)",
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
PNG_SCALE = 2
SERVER_BOOT_TIMEOUT_S = 30.0
UI_TIMEOUT_MS = 15_000
LIT_DIFF = ".graph-svg .is-lit.diff-{kind}"


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


def _wait_until_healthy(base_url: str, proc: "subprocess.Popen[bytes]") -> None:
    deadline = time.monotonic() + SERVER_BOOT_TIMEOUT_S
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"uvicorn exited early with code {proc.returncode}")
        try:
            with urllib.request.urlopen(  # noqa: S310 - fixed loopback http URL
                f"{base_url}/health", timeout=1
            ) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            time.sleep(0.2)
    raise RuntimeError("uvicorn did not become healthy in time")


@pytest.fixture(scope="module")
def live_server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """Run ``app.main:app`` on an ephemeral loopback port with a temp database."""
    db_path = tmp_path_factory.mktemp("e2e-db") / "blast_radius_e2e.db"
    port = _free_loopback_port()
    env = {**os.environ, "BLAST_DB_PATH": str(db_path), "BLAST_ENV": "e2e"}
    command = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--log-level",
        "warning",
    ]
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, local interpreter
        command, cwd=REPO_ROOT, env=env
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        _wait_until_healthy(base_url, proc)
        yield base_url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        chromium = playwright.chromium.launch(headless=True)
        try:
            yield chromium
        finally:
            chromium.close()


def _record_errors(page: Page, errors: list[str]) -> None:
    def on_console(message: ConsoleMessage) -> None:
        if message.type == "error":
            errors.append(f"console: {message.text}")

    def on_page_error(error: Exception) -> None:
        errors.append(f"pageerror: {error}")

    page.on("console", on_console)
    page.on("pageerror", on_page_error)


def _png_dimensions(data: bytes) -> tuple[int, int]:
    assert data[:8] == PNG_MAGIC, "missing PNG magic bytes"
    assert data[12:16] == b"IHDR", "first PNG chunk must be IHDR"
    width, height = struct.unpack(">II", data[16:24])
    return int(width), int(height)


def _svg_dimensions(markup: str) -> tuple[int, int]:
    root = re.search(r"<svg\b[^>]*>", markup)
    assert root, "no <svg> root element"
    width = re.search(r'\swidth="(\d+)"', root.group(0))
    height = re.search(r'\sheight="(\d+)"', root.group(0))
    assert width and height, "standalone SVG must carry pixel width/height"
    return int(width.group(1)), int(height.group(1))


def _download_bytes(download: Download, target: Path) -> bytes:
    assert download.failure() is None
    download.save_as(target)
    data = target.read_bytes()
    assert data, f"empty download: {download.suggested_filename}"
    return data


def _assert_kind_lit(page: Page, lit: str, unlit: str) -> None:
    expect(page.locator(LIT_DIFF.format(kind=lit)).first).to_be_attached()
    expect(page.locator(LIT_DIFF.format(kind=unlit))).to_have_count(0)


def _pressed(locator: Locator, value: str = "true") -> None:
    expect(locator).to_have_attribute("aria-pressed", value)


def _load_cockpit(page: Page, base_url: str) -> None:
    page.goto(f"{base_url}/", wait_until="domcontentloaded")
    expect(page.locator("#health-pill")).to_have_attribute("data-state", "ok")
    expect(page.locator("#health-text")).to_contain_text("E2E / OK")
    svg = page.locator("#graph-canvas svg.graph-svg")
    expect(svg).to_be_visible()
    expect(svg.locator(".nodes > g").first).to_be_attached()
    expect(svg.locator(".edges > g.edge").first).to_be_attached()
    assert svg.locator(".nodes > g").count() >= 2


def _run_sample_diff(page: Page) -> None:
    page.locator("#btn-compare").click()
    expect(page.locator("#diff-modal")).to_be_visible()
    page.locator("#btn-diff-sample").click()
    # Load Sample PR fills both sides and auto-submits the comparison.
    expect(page.locator("#diff-modal")).to_be_hidden()
    # Re-open and explicitly submit the pre-filled form: must stay stable.
    page.locator("#btn-compare").click()
    expect(page.locator("#diff-base-payload")).not_to_have_value("")
    expect(page.locator("#diff-head-payload")).not_to_have_value("")
    page.locator("#btn-diff-submit").click()
    expect(page.locator("#diff-modal")).to_be_hidden()

    expect(page.locator("#diff-banner")).to_be_visible()
    expect(page.locator("#tab-diff")).to_have_attribute("aria-selected", "true")
    expect(page.locator("#panel-diff")).to_be_visible()
    banner = page.locator("#diff-banner-body")
    expect(banner).to_contain_text("Monthly FinOps Delta")
    expect(banner).to_contain_text(re.compile(r"[+-]?\$[\d,]+\.\d{2} / mo"))
    expect(banner).to_contain_text(re.compile(r"\d+ resolved"))
    expect(banner).to_contain_text(re.compile(r"\d+ introduced"))
    for swatch in ("resolved", "introduced"):
        expect(page.locator(f".legend-diff .swatch-{swatch}")).to_be_visible()


def _switch_diff_paths(page: Page) -> None:
    detail = page.locator("#diff-detail")
    introduced = detail.locator(".diff-path-card.is-introduced").first
    resolved = detail.locator(".diff-path-card.is-resolved").first
    pressed_cards = detail.locator("[data-diff-key][aria-pressed='true']")
    overview = detail.locator("#btn-diff-overview")
    expect(introduced).to_be_visible()
    expect(resolved).to_be_visible()
    _pressed(overview)
    expect(page.locator(LIT_DIFF.format(kind="introduced")).first).to_be_attached()
    expect(page.locator(LIT_DIFF.format(kind="resolved")).first).to_be_attached()

    introduced.click()
    _pressed(introduced)
    _pressed(overview, "false")
    _assert_kind_lit(page, lit="introduced", unlit="resolved")

    resolved.click()
    _pressed(resolved)
    _pressed(introduced, "false")
    _assert_kind_lit(page, lit="resolved", unlit="introduced")
    expect(pressed_cards).to_have_count(1)

    overview.click()
    _pressed(overview)
    expect(pressed_cards).to_have_count(0)


def _switch_head_paths(page: Page) -> None:
    page.locator("#tab-paths").click()
    cards = page.locator("#path-list .path-card")
    expect(cards.first).to_be_visible()
    cards.first.click()
    _pressed(cards.first)
    expect(page.locator(".graph-svg .is-lit.on-path").first).to_be_attached()
    expect(page.locator(".graph-svg .is-lit.diff-introduced")).to_have_count(0)
    if cards.count() > 1:
        cards.nth(1).click()
        _pressed(cards.nth(1))
        _pressed(cards.first, "false")
        expect(page.locator(".graph-svg .is-lit.on-path").first).to_be_attached()


def _export_and_verify(page: Page, out_dir: Path) -> None:
    with page.expect_download() as svg_info:
        page.locator("#btn-export-svg").click()
    svg_download = svg_info.value
    assert svg_download.suggested_filename.endswith(".svg")
    markup = _download_bytes(svg_download, out_dir / "export.svg").decode("utf-8")
    assert markup.lstrip().startswith(("<svg", "<?xml"))
    assert markup.rstrip().endswith("</svg>")
    assert not re.search(r"<script\b", markup, re.IGNORECASE)
    svg_w, svg_h = _svg_dimensions(markup)

    with page.expect_download() as png_info:
        page.locator("#btn-export-png").click()
    png_download = png_info.value
    assert png_download.suggested_filename.endswith(".png")
    png = _download_bytes(png_download, out_dir / "export.png")
    assert _png_dimensions(png) == (svg_w * PNG_SCALE, svg_h * PNG_SCALE)


def test_pr_diff_browser_flow(
    live_server: str, browser: Browser, tmp_path: Path
) -> None:
    context = browser.new_context(accept_downloads=True)
    context.set_default_timeout(UI_TIMEOUT_MS)
    page = context.new_page()
    errors: list[str] = []
    _record_errors(page, errors)
    try:
        _load_cockpit(page, live_server)
        _run_sample_diff(page)
        _switch_diff_paths(page)
        _switch_head_paths(page)
        _export_and_verify(page, tmp_path)
    finally:
        context.close()
    assert errors == [], errors
