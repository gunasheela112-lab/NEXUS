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


def test_discovery_events_detect_new_missing_hosts_and_port_changes(tmp_path) -> None:
    from app.services.discovery_history import get_discovery_events

    database = tmp_path / "nexus.db"
    record_discovery_observation(
        {"subnet": "192.168.1.0/24", "hosts_checked": 254, "hosts": [
            {"ip_address": "192.168.1.10", "open_ports": [80, 443]},
            {"ip_address": "192.168.1.20", "open_ports": [22]},
        ]},
        database,
    )
    record_discovery_observation(
        {"subnet": "192.168.1.0/24", "hosts_checked": 254, "hosts": [
            {"ip_address": "192.168.1.10", "open_ports": [443, 8080]},
            {"ip_address": "192.168.1.30", "open_ports": [80]},
        ]},
        database,
    )

    result = get_discovery_events(database)
    events = {(event["type"], event["ip_address"]) for event in result["events"]}
    assert ("host_newly_observed", "192.168.1.30") in events
    assert ("host_not_responding", "192.168.1.20") in events
    assert ("host_ports_changed", "192.168.1.10") in events


def test_discovery_events_require_two_scans_of_same_subnet(tmp_path) -> None:
    from app.services.discovery_history import get_discovery_events

    database = tmp_path / "nexus.db"
    record_discovery_observation(
        {"subnet": "192.168.1.0/24", "hosts_checked": 254, "hosts": []}, database
    )
    assert get_discovery_events(database)["available"] is False
    record_discovery_observation(
        {"subnet": "10.0.0.0/24", "hosts_checked": 254, "hosts": []}, database
    )
    result = get_discovery_events(database)
    assert result["available"] is False
    assert "different subnets" in result["message"]