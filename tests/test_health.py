"""Smoke tests for health endpoint and cockpit shell."""

from fastapi.testclient import TestClient

from app import __version__
from app.main import app


def test_health_endpoint_returns_ok() -> None:
    """GET /health returns structured service metadata."""
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "BlastRadius-IaC"
    assert payload["version"] == __version__ == "1.0.0"


def test_cockpit_root_renders_html() -> None:
    """GET / renders the editorial HTML shell without emojis."""
    client = TestClient(app)
    response = client.get("/")
    assert response.status_code == 200
    assert "BlastRadius-IaC" in response.text
    assert "/static/js/app.js" in response.text
