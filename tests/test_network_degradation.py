"""Tests for historical network degradation analysis."""

from app.services.health_history import record_health_check
from app.services.network_degradation import analyse_network_degradation


def record(database, reachable=True, latency=20.0):
    record_health_check(
        [{"name": "Synthetic endpoint", "reachable": reachable, "latency_ms": latency}],
        database,
    )


def test_detects_persistent_latency_degradation(tmp_path):
    database = tmp_path / "nexus.db"
    for value in (20, 21, 19, 20, 22):
        record(database, latency=value)
    for value in (100, 110, 120):
        record(database, latency=value)

    result = analyse_network_degradation(database, persistence_samples=3)
    target = result["targets"][0]
    assert target["persistent_latency_degradation"] is True
    assert "persistent_latency_degradation" in target["signals"]
    assert target["severity"] == "warning"
    assert target["possible_diagnostic_checks"]


def test_detects_repeated_connectivity_failures(tmp_path):
    database = tmp_path / "nexus.db"
    for _ in range(5):
        record(database)
    record(database, reachable=False, latency=None)
    record(database, reachable=False, latency=None)

    result = analyse_network_degradation(database)
    target = result["targets"][0]
    assert target["consecutive_failures"] == 2
    assert "repeated_connectivity_failure" in target["signals"]
    assert target["severity"] == "critical"


def test_normal_recent_latency_is_not_degraded(tmp_path):
    database = tmp_path / "nexus.db"
    for value in (20, 21, 19, 20, 22, 23, 20, 21):
        record(database, latency=value)

    result = analyse_network_degradation(database)
    assert result["degraded_target_count"] == 0
    assert result["targets"][0]["signals"] == []


def test_missing_history_returns_empty_result(tmp_path):
    result = analyse_network_degradation(tmp_path / "missing.db")
    assert result["available"] is False
    assert result["targets"] == []


def test_invalid_parameters_are_rejected(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        analyse_network_degradation(tmp_path / "missing.db", history_limit=5)
    with pytest.raises(ValueError):
        analyse_network_degradation(tmp_path / "missing.db", persistence_samples=1)
