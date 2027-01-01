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

def test_network_events_endpoint(monkeypatch) -> None:
    expected = {
        "available": True,
        "from_snapshot_id": 1,
        "to_snapshot_id": 2,
        "events": [],
        "count": 0,
    }
    monkeypatch.setattr(network, "get_network_snapshots", lambda limit: [
        {"id": 2, "timestamp": "now", "interfaces": []},
        {"id": 1, "timestamp": "before", "interfaces": []},
    ])
    monkeypatch.setattr(network, "detect_network_events", lambda snapshots: expected)

    response = client.get("/api/v1/network/events")

    assert response.status_code == 200
    assert response.json() == expected
