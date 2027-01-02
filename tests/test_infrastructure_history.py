"""Tests for opt-in gateway and DNS infrastructure assessment history."""

from app.services.infrastructure_history import (
    get_infrastructure_assessment_history,
    record_infrastructure_assessment,
)


def _report(gateway="192.0.2.1", gateway_ok=True, dns="192.0.2.53", dns_ok=True):
    return {
        "gateway_configuration": {"default_gateway": gateway},
        "gateway_and_dns_health": {
            "gateway": {"reachable": gateway_ok},
            "dns_servers": [{"server": dns, "resolves": dns_ok}] if dns else [],
        },
    }


def test_first_assessment_has_no_comparison(tmp_path):
    result = record_infrastructure_assessment(_report(), tmp_path / "nexus.db")
    assert result["comparison_available"] is False
    assert result["changes"] == []


def test_detects_gateway_and_dns_configuration_changes(tmp_path):
    database = tmp_path / "nexus.db"
    record_infrastructure_assessment(_report(), database)
    result = record_infrastructure_assessment(
        _report(gateway="192.0.2.254", dns="192.0.2.54"), database
    )
    assert {item["type"] for item in result["changes"]} == {
        "gateway_address_changed",
        "dns_server_configuration_changed",
    }


def test_detects_reachability_changes_without_configuration_change(tmp_path):
    database = tmp_path / "nexus.db"
    record_infrastructure_assessment(_report(), database)
    result = record_infrastructure_assessment(
        _report(gateway_ok=False, dns_ok=False), database
    )
    assert {item["type"] for item in result["changes"]} == {
        "gateway_reachability_changed",
        "dns_server_reachability_changed",
    }


def test_history_is_bounded_and_newest_first(tmp_path):
    database = tmp_path / "nexus.db"
    for reachable in (True, False, True):
        record_infrastructure_assessment(_report(gateway_ok=reachable), database)
    result = get_infrastructure_assessment_history(limit=2, db_path=database)
    assert result["count"] == 2
    assert result["assessments"][0]["state"]["gateway"]["reachable"] is True
    assert result["assessments"][1]["state"]["gateway"]["reachable"] is False


def test_history_handles_missing_database(tmp_path):
    result = get_infrastructure_assessment_history(db_path=tmp_path / "missing.db")
    assert result == {"available": False, "assessments": [], "count": 0}
