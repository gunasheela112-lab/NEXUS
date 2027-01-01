"""Tests for consolidated network investigation reports."""

from app.services.discovery_history import record_discovery_observation
from app.services.investigation_report import build_investigation_report


def test_report_combines_latest_scan_evidence(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    record_discovery_observation(
        {
            "subnet": "192.168.1.0/24",
            "hosts_checked": 254,
            "hosts": [
                {"ip_address": "192.168.1.10", "open_ports": [22, 443, 45678]},
                {"ip_address": "192.168.1.20", "open_ports": []},
            ],
        },
        database,
    )

    result = build_investigation_report(database)

    assert result["available"] is True
    report = result["report"]
    assert report["scan"]["responding_hosts"] == 2
    assert report["summary"]["possible_services"] == 2
    assert report["summary"]["unclassified_ports"] == 1
    assert report["hosts"][0]["possible_role"] == "mixed_service_host"
    assert report["hosts"][0]["role_confidence"] == "low"
    assert report["security_assessment"]["attack_confirmed"] is False
    assert report["summary"]["comparison_available"] is False


def test_report_without_scan_is_unavailable(tmp_path) -> None:
    result = build_investigation_report(tmp_path / "missing.db")

    assert result["available"] is False
    assert result["report"] is None
