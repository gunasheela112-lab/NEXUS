"""Tests for read-only network information endpoints."""

from fastapi.testclient import TestClient

from app.api import network
from app.main import app

client = TestClient(app)


def test_network_interfaces_endpoint(monkeypatch) -> None:
    expected = [
        {
            "name": "Ethernet",
            "is_up": True,
            "addresses": [
                {
                    "family": "IPv4",
                    "address": "192.168.1.10",
                    "netmask": "255.255.255.0",
                    "broadcast": "192.168.1.255",
                }
            ],
        }
    ]
    monkeypatch.setattr(network, "get_network_interfaces", lambda: expected)

    response = client.get("/api/v1/network/interfaces")

    assert response.status_code == 200
    assert response.json() == {"interfaces": expected}
