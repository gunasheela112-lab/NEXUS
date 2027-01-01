"""Tests for persistent local network inventory observations."""

from app.services.inventory import get_inventory_history, record_inventory_observation


def test_inventory_history_tracks_first_last_seen_and_presence(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    first = [
        {
            "name": "Ethernet",
            "mac_address": "00:11:22:33:44:55",
            "is_up": True,
            "speed_mbps": 1000,
            "addresses": [{"family": "IPv4", "address": "192.168.1.10"}],
        },
        {
            "name": "Wi-Fi",
            "mac_address": "AA:BB:CC:DD:EE:FF",
            "is_up": True,
            "speed_mbps": 300,
            "addresses": [{"family": "IPv4", "address": "192.168.1.11"}],
        },
    ]
    second = [
        {
            "name": "Ethernet",
            "mac_address": "00:11:22:33:44:55",
            "is_up": False,
            "speed_mbps": 1000,
            "addresses": [{"family": "IPv4", "address": "192.168.1.20"}],
        }
    ]

    first_scan = record_inventory_observation(first, database)
    second_scan = record_inventory_observation(second, database)
    history = get_inventory_history(database)

    assert first_scan["count"] == 2
    assert second_scan["count"] == 1
    assert history["count"] == 2
    ethernet, wifi = history["devices"]
    assert ethernet["identity"] == "00:11:22:33:44:55"
    assert ethernet["present"] is True
    assert ethernet["status"] == "down"
    assert ethernet["ip_addresses"] == ["192.168.1.10", "192.168.1.20"]
    assert wifi["identity"] == "AA:BB:CC:DD:EE:FF"
    assert wifi["present"] is False


def test_inventory_history_handles_missing_database(tmp_path) -> None:
    result = get_inventory_history(tmp_path / "missing.db")

    assert result == {"latest_scan_id": None, "devices": [], "count": 0}


def test_inventory_identity_falls_back_to_interface_name(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    record_inventory_observation(
        [{"name": "Loopback", "mac_address": None, "addresses": []}],
        database,
    )

    result = get_inventory_history(database)

    assert result["devices"][0]["identity"] == "interface:Loopback"
    assert result["devices"][0]["present"] is True
