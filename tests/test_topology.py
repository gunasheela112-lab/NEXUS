"""Tests for evidence-limited network topology views."""

from app.services.discovery_history import record_discovery_observation
from app.services.topology import get_latest_network_topology


def test_topology_uses_latest_scan_and_models_observed_ports(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    record_discovery_observation(
        {
            "subnet": "192.168.1.0/24",
            "hosts_checked": 254,
            "hosts": [{"ip_address": "192.168.1.10", "open_ports": [22]}],
        },
        database,
    )
    record_discovery_observation(
        {
            "subnet": "192.168.1.0/24",
            "hosts_checked": 254,
            "hosts": [
                {"ip_address": "192.168.1.20", "open_ports": [443, 80, 443]},
                {"ip_address": "192.168.1.30", "open_ports": []},
            ],
        },
        database,
    )

    result = get_latest_network_topology(database)

    assert result["available"] is True
    assert result["scan_id"] == 2
    assert result["subnet"] == "192.168.1.0/24"
    assert result["count"] == 2
    assert [node["id"] for node in result["nodes"]] == [
        "subnet:192.168.1.0/24",
        "host:192.168.1.20",
        "service:192.168.1.20:80",
        "service:192.168.1.20:443",
        "host:192.168.1.30",
    ]
    assert result["edges"][0] == {
        "source": "subnet:192.168.1.0/24",
        "target": "host:192.168.1.20",
        "relationship": "responded_in_scan",
    }


def test_topology_without_scan_is_unavailable(tmp_path) -> None:
    result = get_latest_network_topology(tmp_path / "missing.db")

    assert result["available"] is False
    assert result["nodes"] == []
    assert result["edges"] == []
