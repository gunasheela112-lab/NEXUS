"""Tests for local device identity and behaviour intelligence."""

from app.services.device_intelligence import build_device_intelligence
from app.services.inventory import record_inventory_observation


def test_device_profile_tracks_identity_and_ip_changes(tmp_path):
    database = tmp_path / "nexus.db"
    record_inventory_observation(
        [{
            "name": "Interface A",
            "mac_address": "02:00:00:00:00:01",
            "is_up": True,
            "speed_mbps": 1000,
            "addresses": [{"family": "IPv4", "address": "192.0.2.10"}],
        }],
        database,
    )
    record_inventory_observation(
        [{
            "name": "Interface A",
            "mac_address": "02:00:00:00:00:01",
            "is_up": False,
            "speed_mbps": 100,
            "addresses": [{"family": "IPv4", "address": "192.0.2.11"}],
        }],
        database,
    )

    result = build_device_intelligence(database)
    device = result["devices"][0]
    assert device["identity"] == "02:00:00:00:00:01"
    assert device["mac_address_type"] == "locally_administered_or_randomised"
    assert device["present"] is True
    assert device["sightings"] == 2
    assert {event["type"] for event in device["behaviour_changes"]} == {
        "ip_addresses_changed",
        "interface_status_changed",
        "reported_link_speed_changed",
    }


def test_universally_administered_mac_is_classified_without_vendor_guess(tmp_path):
    database = tmp_path / "nexus.db"
    record_inventory_observation(
        [{
            "name": "Interface B",
            "mac_address": "00:11:22:33:44:55",
            "is_up": True,
            "speed_mbps": 100,
            "addresses": [],
        }],
        database,
    )
    device = build_device_intelligence(database)["devices"][0]
    assert device["mac_address_type"] == "universally_administered"
    assert device["vendor"].startswith("Not resolved")


def test_missing_database_returns_empty_result(tmp_path):
    result = build_device_intelligence(tmp_path / "missing.db")
    assert result["available"] is False
    assert result["devices"] == []
    assert result["events"] == []


def test_interface_name_fallback_remains_supported(tmp_path):
    database = tmp_path / "nexus.db"
    record_inventory_observation(
        [{"name": "Loopback", "mac_address": None, "is_up": True, "addresses": []}],
        database,
    )
    device = build_device_intelligence(database)["devices"][0]
    assert device["identity"] == "interface:Loopback"
    assert device["mac_address_type"] == "unknown"


def test_device_vendor_is_resolved_from_local_registry(tmp_path):
    database = tmp_path / "nexus.db"
    registry = tmp_path / "oui.csv"
    registry.write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        "MA-L,001122,Example Systems,Example Address\n",
        encoding="utf-8",
    )
    record_inventory_observation(
        [{
            "name": "Interface C",
            "mac_address": "00:11:22:33:44:55",
            "is_up": True,
            "speed_mbps": 1000,
            "addresses": [],
        }],
        database,
    )

    device = build_device_intelligence(database, registry)["devices"][0]
    assert device["vendor"] == "Example Systems"
    assert device["vendor_lookup_status"] == "resolved"
    assert device["vendor_assignment"] == "001122"


def test_local_randomised_mac_is_not_vendor_resolved(tmp_path):
    database = tmp_path / "nexus.db"
    registry = tmp_path / "oui.csv"
    registry.write_text(
        "Assignment,Organization Name\n001122,Example Systems\n",
        encoding="utf-8",
    )
    record_inventory_observation(
        [{
            "name": "Interface D",
            "mac_address": "02:11:22:33:44:55",
            "is_up": True,
            "speed_mbps": 100,
            "addresses": [],
        }],
        database,
    )

    device = build_device_intelligence(database, registry)["devices"][0]
    assert device["vendor_lookup_status"] == "locally_administered"
    assert device["vendor_assignment"] is None
