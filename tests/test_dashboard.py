"""Tests for the NEXUS dashboard page."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_dashboard_is_served() -> None:
    """The dashboard route should return the HTML interface."""
    response = client.get("/dashboard")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "NEXUS" in response.text
    assert "Network overview" in response.text
