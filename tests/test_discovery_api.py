"""API tests for the bounded, authorised LAN discovery endpoint."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_discovery_endpoint_requires_explicit_authorisation() -> None:
    response = client.post(
        "/api/v1/network/discovery",
        json={"subnet": "192.168.1.0/24", "authorised": False},
    )

    assert response.status_code == 403


def test_discovery_endpoint_rejects_public_subnets() -> None:
    response = client.post(
        "/api/v1/network/discovery",
        json={"subnet": "8.8.8.0/24", "authorised": True},
    )

    assert response.status_code == 400
