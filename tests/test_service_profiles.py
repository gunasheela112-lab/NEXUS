"""Tests for heuristic TCP service exposure profiles."""

from app.services.discovery_history import record_discovery_observation
from app.services.service_profiles import (
    classify_device_roles,
    classify_service_profiles,
    get_latest_device_roles,
    get_latest_service_profiles,
)


def test_classifies_common_ports_as_possible_services() -> None:
    result = classify_service_profiles(
        [{"ip_address": "192.168.1.10", "open_ports": [22, 443, 3389]}]
    )
    profile = result["profiles"][0]
    assert [item["possible_service"] for item in profile["possible_services"]] == [
        "SSH",
        "HTTPS",
        "RDP",
    ]
    assert profile["possible_services"][2]["review_level"] == "review"
    assert all(item["confidence"] == "low" for item in profile["possible_services"])


def test_keeps_unknown_ports_unclassified() -> None:
    result = classify_service_profiles(
        [{"ip_address": "192.168.1.20", "open_ports": [45678]}]
    )
    profile = result["profiles"][0]
    assert profile["possible_services"] == []
    assert profile["unclassified_ports"] == [45678]


def test_deduplicates_ports_and_sorts_hosts() -> None:
    result = classify_service_profiles(
        [
            {"ip_address": "192.168.1.20", "open_ports": [80, 80]},
            {"ip_address": "192.168.1.10", "open_ports": [22]},
        ]
    )
    assert [item["ip_address"] for item in result["profiles"]] == [
        "192.168.1.10",
        "192.168.1.20",
    ]
    assert result["profiles"][1]["observed_ports"] == [80]


def test_latest_profiles_use_only_latest_scan(tmp_path) -> None:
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
            "hosts": [{"ip_address": "192.168.1.20", "open_ports": [443]}],
        },
        database,
    )

    result = get_latest_service_profiles(database)

    assert result["available"] is True
    assert result["scan_id"] == 2
    assert [item["ip_address"] for item in result["profiles"]] == ["192.168.1.20"]
    assert result["profiles"][0]["possible_services"][0]["possible_service"] == "HTTPS"


def test_no_scan_returns_clear_unavailable_response(tmp_path) -> None:
    result = get_latest_service_profiles(tmp_path / "missing.db")
    assert result["available"] is False
    assert result["profiles"] == []


def test_classifies_possible_device_roles_from_service_categories() -> None:
    result = classify_device_roles(
        [
            {
                "ip_address": "192.168.1.10",
                "possible_services": [
                    {"possible_service": "HTTPS", "category": "web"},
                    {"possible_service": "SSH", "category": "remote_administration"},
                ],
            },
            {
                "ip_address": "192.168.1.20",
                "possible_services": [],
            },
        ]
    )

    assert result["roles"][0]["possible_role"] == "mixed_service_host"
    assert result["roles"][0]["confidence"] == "low"
    assert result["roles"][1]["possible_role"] == "unknown_host"


def test_latest_device_roles_use_latest_authorised_scan(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    record_discovery_observation(
        {
            "subnet": "192.168.1.0/24",
            "hosts_checked": 254,
            "hosts": [{"ip_address": "192.168.1.10", "open_ports": [443]}],
        },
        database,
    )

    result = get_latest_device_roles(database)

    assert result["available"] is True
    assert result["roles"][0]["possible_role"] == "possible_web_host"
    assert result["roles"][0]["confidence"] == "low"


def test_latest_device_roles_without_scan_is_unavailable(tmp_path) -> None:
    result = get_latest_device_roles(tmp_path / "missing.db")
    assert result["available"] is False
    assert result["roles"] == []
