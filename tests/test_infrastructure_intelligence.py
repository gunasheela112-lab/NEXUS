"""Tests for unified gateway and infrastructure health intelligence."""

from app.services import infrastructure_intelligence


def test_infrastructure_report_combines_sources_and_flags_review(monkeypatch):
    monkeypatch.setattr(
        infrastructure_intelligence,
        "get_network_context",
        lambda: {
            "available": True,
            "default_gateway": "192.0.2.1",
            "dns_servers": ["192.0.2.53"],
            "limitations": [],
        },
    )
    monkeypatch.setattr(
        infrastructure_intelligence,
        "get_network_health",
        lambda domain: {
            "available": True,
            "gateway": {
                "address": "192.0.2.1",
                "reachable": False,
                "error": "No reply",
            },
            "dns_servers": [{"server": "192.0.2.53", "resolves": False}],
        },
    )
    monkeypatch.setattr(
        infrastructure_intelligence,
        "build_device_intelligence",
        lambda db_path=None: {
            "available": True,
            "count": 2,
            "events": [],
            "limitations": [],
        },
    )
    monkeypatch.setattr(
        infrastructure_intelligence,
        "get_health_check_history",
        lambda limit, db_path=None: {
            "available": True,
            "count": 4,
            "targets": [
                {
                    "name": "synthetic-target",
                    "availability_percent": 75.0,
                    "latest_reachable": False,
                }
            ],
        },
    )

    result = infrastructure_intelligence.build_infrastructure_intelligence()

    assert result["available"] is True
    assert result["device_inventory"]["device_count"] == 2
    assert result["historical_health"]["run_count"] == 4
    assert result["finding_count"] == 3
    assert result["attack_confirmed"] is False
    assert result["root_cause_confirmed"] is False


def test_healthy_infrastructure_has_no_findings(monkeypatch):
    monkeypatch.setattr(
        infrastructure_intelligence,
        "get_network_context",
        lambda: {
            "available": True,
            "default_gateway": "192.0.2.1",
            "dns_servers": ["192.0.2.53"],
        },
    )
    monkeypatch.setattr(
        infrastructure_intelligence,
        "get_network_health",
        lambda domain: {
            "available": True,
            "gateway": {"address": "192.0.2.1", "reachable": True},
            "dns_servers": [{"server": "192.0.2.53", "resolves": True}],
        },
    )
    monkeypatch.setattr(
        infrastructure_intelligence,
        "build_device_intelligence",
        lambda db_path=None: {
            "available": False,
            "count": 0,
            "events": [],
            "limitations": [],
        },
    )
    monkeypatch.setattr(
        infrastructure_intelligence,
        "get_health_check_history",
        lambda limit, db_path=None: {
            "available": False,
            "count": 0,
            "targets": [],
        },
    )

    result = infrastructure_intelligence.build_infrastructure_intelligence()

    assert result["finding_count"] == 0
    assert result["findings"] == []
