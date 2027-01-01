"""Tests for service exposure change intelligence."""

# ruff: noqa: E501

from app.services import exposure_intelligence


def test_new_remote_service_is_reported(monkeypatch):
    monkeypatch.setattr(
        exposure_intelligence,
        "get_discovery_events",
        lambda db_path=None: {
            "available": True,
            "from_scan_id": 1,
            "to_scan_id": 2,
            "subnet": "192.168.1.0/24",
            "events": [
                {
                    "type": "host_ports_changed",
                    "ip_address": "192.168.1.20",
                    "added_ports": [22, 3389, 12345],
                }
            ],
        },
    )
    result = exposure_intelligence.build_service_exposure_intelligence()
    assert result["count"] == 1
    host = result["hosts"][0]
    assert host["priority"] == "high"
    assert [item["port"] for item in host["newly_responding_ports"]] == [22, 3389]
    assert result["attack_confirmed"] is False
    assert result["vulnerability_confirmed"] is False


def test_no_new_review_ports_returns_no_findings(monkeypatch):
    monkeypatch.setattr(
        exposure_intelligence,
        "get_discovery_events",
        lambda db_path=None: {
            "available": True,
            "events": [{
                "type": "host_ports_changed",
                "ip_address": "192.168.1.30",
                "added_ports": [12345],
            }],
        },
    )
    result = exposure_intelligence.build_service_exposure_intelligence()
    assert result["hosts"] == []
    assert result["count"] == 0


def test_requires_two_comparable_scans(monkeypatch):
    monkeypatch.setattr(
        exposure_intelligence,
        "get_discovery_events",
        lambda db_path=None: {
            "available": False,
            "message": "At least two discovery scans are required.",
            "events": [],
        },
    )
    result = exposure_intelligence.build_service_exposure_intelligence()
    assert result["available"] is False
    assert result["findings"] == []


def test_newly_responding_telnet_is_high_priority(monkeypatch):
    monkeypatch.setattr(
        exposure_intelligence,
        "get_discovery_events",
        lambda db_path=None: {
            "available": True,
            "events": [{
                "type": "host_ports_changed",
                "ip_address": "192.168.1.40",
                "added_ports": [23],
            }],
        },
    )
    result = exposure_intelligence.build_service_exposure_intelligence()
    assert result["hosts"][0]["priority"] == "high"
    assert result["hosts"][0]["newly_responding_ports"][0]["possible_service"] == "Telnet remote access"
