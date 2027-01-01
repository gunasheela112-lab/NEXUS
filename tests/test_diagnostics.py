"""Tests for the NEXUS diagnostic planner and recorded outcomes."""

from app.services.diagnostics import (
    build_diagnostic_recommendations,
    get_diagnostic_history,
    record_diagnostic_outcome,
)


def test_active_connectivity_alert_produces_prioritised_plan(tmp_path):
    from app.services.alerts import evaluate_health_alerts
    from app.services.health_history import record_health_check

    database = tmp_path / "nexus.db"
    checks = [{"name": "Gateway", "host": "192.168.1.1", "reachable": False}]
    for _ in range(2):
        record_health_check(checks, database)
        evaluate_health_alerts(checks, database)

    result = build_diagnostic_recommendations(database)

    assert result["count"] == 1
    recommendation = result["recommendations"][0]
    assert recommendation["diagnostic_type"] == "connectivity_loss"
    assert recommendation["priority"] == "critical"
    assert recommendation["steps"]
    assert recommendation["safety"].startswith("Read-only")


def test_no_current_signals_returns_empty_plan(tmp_path):
    result = build_diagnostic_recommendations(tmp_path / "empty.db")

    assert result["available"] is False
    assert result["recommendations"] == []


def test_outcome_is_persisted_with_before_evidence(tmp_path):
    database = tmp_path / "nexus.db"
    evidence = [{"source": "health_alert", "message": "Gateway unreachable"}]

    saved = record_diagnostic_outcome(
        "connectivity_loss:Gateway",
        "Gateway",
        "issue_confirmed",
        "Gateway did not respond to the approved check.",
        evidence,
        database,
    )
    history = get_diagnostic_history(db_path=database)

    assert saved["id"] == 1
    assert history["count"] == 1
    assert history["records"][0]["outcome"] == "issue_confirmed"
    assert history["records"][0]["evidence_before"] == evidence


def test_invalid_outcome_is_rejected(tmp_path):
    import pytest

    with pytest.raises(ValueError, match="Outcome must be"):
        record_diagnostic_outcome(
            "diagnostic:host",
            "host",
            "blocked",
            db_path=tmp_path / "nexus.db",
        )


def test_diagnostic_notes_length_is_limited(tmp_path):
    import pytest

    with pytest.raises(ValueError, match="2000 characters"):
        record_diagnostic_outcome(
            "diagnostic:host",
            "host",
            "inconclusive",
            "x" * 2001,
            db_path=tmp_path / "nexus.db",
        )


def test_history_handles_missing_database(tmp_path):
    assert get_diagnostic_history(db_path=tmp_path / "missing.db") == {
        "records": [],
        "count": 0,
    }
