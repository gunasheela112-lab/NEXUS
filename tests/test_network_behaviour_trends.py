"""Tests for comparative network behaviour trends."""

import pytest

from app.services.health_history import record_health_check
from app.services.network_behaviour_trends import analyse_network_behaviour_trends


def record(database, reachable=True, latency=20.0):
    record_health_check(
        [{"name": "Synthetic endpoint", "reachable": reachable, "latency_ms": latency}],
        database,
    )


def test_classifies_degrading_latency_trend(tmp_path):
    database = tmp_path / "nexus.db"
    for latency in (20, 21, 19, 20, 22):
        record(database, latency=latency)
    for latency in (80, 90, 100, 110, 120):
        record(database, latency=latency)

    result = analyse_network_behaviour_trends(database)
    trend = result["trends"][0]

    assert trend["classification"] == "degrading"
    assert trend["median_latency_delta_ms"] > 20
    assert result["degrading_count"] == 1


def test_classifies_improving_availability_trend(tmp_path):
    database = tmp_path / "nexus.db"
    for _ in range(5):
        record(database, reachable=False, latency=None)
    for _ in range(5):
        record(database, reachable=True)

    result = analyse_network_behaviour_trends(database)
    assert result["trends"][0]["classification"] == "improving"


def test_insufficient_history_is_reported(tmp_path):
    database = tmp_path / "nexus.db"
    for _ in range(4):
        record(database)

    result = analyse_network_behaviour_trends(database)
    assert result["trends"][0]["classification"] == "insufficient_history"
    assert result["insufficient_history"] == ["Synthetic endpoint"]


def test_stable_history_is_not_flagged(tmp_path):
    database = tmp_path / "nexus.db"
    for latency in (20, 21, 19, 20, 22, 21, 20, 19, 22, 20):
        record(database, latency=latency)

    result = analyse_network_behaviour_trends(database)
    assert result["trends"][0]["classification"] == "stable"
    assert result["degrading_count"] == 0


def test_rejects_invalid_window_settings(tmp_path):
    with pytest.raises(ValueError):
        analyse_network_behaviour_trends(tmp_path / "missing.db", window_size=2)
    with pytest.raises(ValueError):
        analyse_network_behaviour_trends(
            tmp_path / "missing.db",
            window_size=3,
            minimum_samples=4,
        )
