"""Tests for explainable network root-cause hypotheses."""

from app.services.health_history import record_health_check
from app.services.root_cause import analyse_root_causes


def record(database, checks):
    record_health_check(checks, database)


def test_multiple_failed_targets_suggest_shared_path_hypothesis(tmp_path):
    database = tmp_path / "nexus.db"
    for _ in range(5):
        record(database, [
            {"name": "Gateway", "reachable": True, "latency_ms": 5.0},
            {"name": "External A", "reachable": True, "latency_ms": 20.0},
            {"name": "External B", "reachable": True, "latency_ms": 25.0},
        ])
    for _ in range(2):
        record(database, [
            {"name": "Gateway", "reachable": False, "latency_ms": None},
            {"name": "External A", "reachable": False, "latency_ms": None},
            {"name": "External B", "reachable": False, "latency_ms": None},
        ])

    result = analyse_root_causes(database)
    assert result["root_cause_confirmed"] is False
    assert result["hypothesis_count"] >= 1
    assert result["hypotheses"][0]["hypothesis_id"] == "shared_connectivity_path"
    assert result["hypotheses"][0]["status"] == "unconfirmed_hypothesis"


def test_one_failed_target_suggests_target_specific_hypothesis(tmp_path):
    database = tmp_path / "nexus.db"
    for _ in range(5):
        record(database, [
            {"name": "Endpoint A", "reachable": True, "latency_ms": 20.0},
            {"name": "Endpoint B", "reachable": True, "latency_ms": 25.0},
        ])
    for _ in range(2):
        record(database, [
            {"name": "Endpoint A", "reachable": False, "latency_ms": None},
            {"name": "Endpoint B", "reachable": True, "latency_ms": 25.0},
        ])

    result = analyse_root_causes(database)
    assert any(
        item["hypothesis_id"] == "target_or_path_specific_connectivity"
        for item in result["hypotheses"]
    )


def test_normal_history_does_not_claim_a_confirmed_cause(tmp_path):
    database = tmp_path / "nexus.db"
    for value in (20, 21, 19, 20, 22, 21, 20):
        record(database, [
            {"name": "Endpoint", "reachable": True, "latency_ms": value}
        ])

    result = analyse_root_causes(database)
    assert result["root_cause_confirmed"] is False
    assert result["attack_confirmed"] is False
    assert result["hypotheses"][0]["hypothesis_id"] == (
        "no_supported_degradation_hypothesis"
    )


def test_missing_history_returns_no_supported_hypothesis(tmp_path):
    result = analyse_root_causes(tmp_path / "missing.db")
    assert result["available"] is False
    assert result["hypothesis_count"] == 0
    assert result["hypotheses"] == []
