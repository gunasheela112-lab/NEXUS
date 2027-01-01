"""Basic tests for the NEXUS API."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_root_endpoint() -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["name"] == "NEXUS"
    assert response.json()["status"] == "running"


def test_health_endpoint() -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}


def test_dashboard_endpoint() -> None:
    response = client.get("/dashboard")

    assert response.status_code == 200
    assert "NEXUS | Network Intelligence" in response.text
    assert "Network overview" in response.text
