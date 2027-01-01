"""Tests for historical network baseline analysis."""

from app.services.baselines import analyse_network_baselines
from app.services.health_history import record_health_check


def _record(database, latency=20.0, reachable=True):
    record_health_check(
        [{"name": "Gateway", "reachable": reachable, "latency_ms": latency}],
        database,
    )


def test_baseline_uses_previous_samples_and_flags_latency_deviation(tmp_path):
    database = tmp_path / "nexus.db"
    for latency in (20, 21, 19, 20, 22):
        _record(database, latency=latency)
    _record(database, latency=100)

    result = analyse_network_baselines(database)
    target = result["targets"][0]

    assert target["historical_samples"] == 5
    assert target["baseline_latency_ms"] == 20
    assert target["latest_latency_ms"] == 100
    assert target["deviation_detected"] is True
    assert result["deviation_count"] == 1


def test_baseline_does_not_flag_normal_variation(tmp_path):
    database = tmp_path / "nexus.db"
    for latency in (20, 21, 19, 20, 22, 23):
        _record(database, latency=latency)

    result = analyse_network_baselines(database)

    assert result["deviation_count"] == 0
    assert result["targets"][0]["deviation_detected"] is False


def test_baseline_flags_unexpected_connectivity_loss(tmp_path):
    database = tmp_path / "nexus.db"
    for _ in range(5):
        _record(database)
    _record(database, latency=None, reachable=False)

    result = analyse_network_baselines(database)

    assert result["targets"][0]["baseline_availability_percent"] == 100
    assert result["targets"][0]["deviation_detected"] is True
    assert any("connectivity" in reason.lower() for reason in result["targets"][0]["reasons"])


def test_baseline_waits_for_enough_history(tmp_path):
    database = tmp_path / "nexus.db"
    for latency in (20, 21, 22):
        _record(database, latency=latency)

    result = analyse_network_baselines(database)

    assert result["available"] is False
    assert result["targets"] == []
    assert result["insufficient_history"] == ["Gateway"]


def test_baseline_handles_missing_database(tmp_path):
    result = analyse_network_baselines(tmp_path / "missing.db")

    assert result["available"] is False
    assert result["targets"] == []
