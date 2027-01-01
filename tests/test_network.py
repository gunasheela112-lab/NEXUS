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

def test_network_inventory_endpoint(monkeypatch) -> None:
    interfaces = [
        {
            "name": "Ethernet",
            "mac_address": "00:11:22:33:44:55",
            "is_up": True,
            "speed_mbps": 1000,
            "addresses": [
                {"family": "IPv4", "address": "192.168.1.10"},
                {"family": "IPv6", "address": "fe80::1"},
            ],
        }
    ]
    monkeypatch.setattr(network, "get_network_interfaces", lambda: interfaces)

    response = client.get("/api/v1/network/inventory")

    assert response.status_code == 200
    assert response.json() == {
        "devices": [
            {
                "identity": "00:11:22:33:44:55",
                "interface": "Ethernet",
                "mac_address": "00:11:22:33:44:55",
                "ip_addresses": ["192.168.1.10", "fe80::1"],
                "status": "up",
                "speed_mbps": 1000,
            }
        ],
        "count": 1,
    }

def test_inventory_scan_endpoint(monkeypatch) -> None:
    interfaces = [{"name": "Ethernet", "mac_address": "00:11:22:33:44:55"}]
    expected = {"scan_id": 3, "timestamp": "2027-01-01T00:00:00+00:00", "count": 1}
    monkeypatch.setattr(network, "get_network_interfaces", lambda: interfaces)
    monkeypatch.setattr(
        network,
        "record_inventory_observation",
        lambda observed: expected,
    )

    response = client.post("/api/v1/network/inventory/scan")

    assert response.status_code == 200
    assert response.json() == expected


def test_inventory_history_endpoint(monkeypatch) -> None:
    expected = {"latest_scan_id": 3, "devices": [], "count": 0}
    monkeypatch.setattr(network, "get_inventory_history", lambda: expected)

    response = client.get("/api/v1/network/inventory/history")

    assert response.status_code == 200
    assert response.json() == expected
