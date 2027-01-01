"""Tests for persistent NEXUS health alerts."""

from app.services.alerts import evaluate_health_alerts, get_alert_history
from app.services.health_history import record_health_check


def _record(database, reachable=True, latency=20.0):
    checks = [
        {
            "name": "Gateway",
            "host": "192.168.1.1",
            "reachable": reachable,
            "latency_ms": latency,
        }
    ]
    record_health_check(checks, database)
    return checks


def test_connectivity_alert_requires_consecutive_failures_and_recovers(tmp_path):
    database = tmp_path / "nexus.db"

    checks = _record(database, reachable=False)
    assert evaluate_health_alerts(checks, database)["opened"] == []
    checks = _record(database, reachable=False)
    result = evaluate_health_alerts(checks, database)

    assert result["opened"][0]["type"] == "connectivity_loss"
    active = get_alert_history(db_path=database)
    assert active["active_count"] == 1
    assert active["active"][0]["severity"] == "critical"

    checks = _record(database, reachable=True)
    result = evaluate_health_alerts(checks, database)
    assert result["recovered"][0]["type"] == "connectivity_loss"
    history = get_alert_history(db_path=database)
    assert history["active_count"] == 0
    assert history["events"][0]["event"] == "recovered"


def test_repeated_failure_does_not_duplicate_active_alert(tmp_path):
    database = tmp_path / "nexus.db"
    for _ in range(3):
        checks = _record(database, reachable=False)
        result = evaluate_health_alerts(checks, database)

    history = get_alert_history(db_path=database)
    assert history["active_count"] == 1
    assert sum(event["event"] == "triggered" for event in history["events"]) == 1
    assert result["opened"] == []


def test_latency_alert_requires_consecutive_high_samples(tmp_path, monkeypatch):
    database = tmp_path / "nexus.db"
    monkeypatch.setenv("NEXUS_ALERT_LATENCY_THRESHOLD_MS", "100")

    checks = _record(database, latency=150)
    assert evaluate_health_alerts(checks, database)["opened"] == []
    checks = _record(database, latency=180)
    result = evaluate_health_alerts(checks, database)

    assert result["opened"][0]["type"] == "high_latency"
    assert result["opened"][0]["severity"] == "warning"


def test_normal_latency_does_not_open_alert(tmp_path, monkeypatch):
    database = tmp_path / "nexus.db"
    monkeypatch.setenv("NEXUS_ALERT_LATENCY_THRESHOLD_MS", "100")

    for latency in (20, 30, 40):
        checks = _record(database, latency=latency)
        evaluate_health_alerts(checks, database)

    assert get_alert_history(db_path=database)["active_count"] == 0


def test_alert_history_handles_missing_database(tmp_path):
    result = get_alert_history(db_path=tmp_path / "missing.db")

    assert result == {"active": [], "events": [], "active_count": 0, "event_count": 0}
