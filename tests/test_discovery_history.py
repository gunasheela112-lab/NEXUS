"""Tests for historical authorised LAN discovery observations."""

from app.services.discovery_history import get_discovery_history, record_discovery_observation


def test_history_tracks_first_last_seen_ports_and_latest_presence(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    first = {
        "subnet": "192.168.1.0/24",
        "hosts_checked": 254,
        "hosts": [{"ip_address": "192.168.1.10", "open_ports": [80]}],
    }
    second = {
        "subnet": "192.168.1.0/24",
        "hosts_checked": 254,
        "hosts": [
            {"ip_address": "192.168.1.10", "open_ports": [443]},
            {"ip_address": "192.168.1.20", "open_ports": [22]},
        ],
    }
    record_discovery_observation(first, database)
    record_discovery_observation(second, database)
    history = get_discovery_history(database)

    assert history["count"] == 2
    host = next(item for item in history["hosts"] if item["ip_address"] == "192.168.1.10")
    assert host["open_ports"] == [80, 443]
    assert host["present_in_latest_scan"] is True
    assert len(history["scans"]) == 2


def test_empty_discovery_history(tmp_path) -> None:
    assert get_discovery_history(tmp_path / "missing.db") == {
        "latest_scan_id": None, "scans": [], "hosts": [], "count": 0
    }


def test_host_not_seen_in_latest_scan_is_retained(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    record_discovery_observation(
        {"subnet": "10.0.0.0/24", "hosts_checked": 254,
         "hosts": [{"ip_address": "10.0.0.5", "open_ports": [22]}]},
        database,
    )
    record_discovery_observation(
        {"subnet": "10.0.0.0/24", "hosts_checked": 254, "hosts": []},
        database,
    )
    history = get_discovery_history(database)
    assert history["hosts"][0]["present_in_latest_scan"] is False
