"""Tests for unified incident intelligence timeline."""

# ruff: noqa: E501

from app.services import incident_intelligence


def test_combines_historical_and_current_evidence(monkeypatch):
    monkeypatch.setattr(incident_intelligence, "get_alert_history", lambda limit=100, db_path=None: {
        "events": [{"timestamp": "2026-12-01T10:00:00+00:00", "event": "triggered",
                    "target": "gateway", "message": "Gateway unreachable",
                    "alert_type": "connectivity_loss", "severity": "critical", "id": 4}],
        "active": [],
    })
    monkeypatch.setattr(incident_intelligence, "get_diagnostic_history", lambda limit=100, db_path=None: {
        "records": [{"recorded_at": "2026-12-01T11:00:00+00:00", "entity": "gateway",
                     "diagnostic_key": "connectivity_loss:gateway",
                     "outcome": "inconclusive", "notes": "Still checking", "id": 9}],
    })
    monkeypatch.setattr(incident_intelligence, "list_investigation_cases", lambda db_path=None: {
        "cases": [{"id": 2, "title": "Gateway review", "status": "open",
                   "created_at": "2026-12-01T09:00:00+00:00", "notes": "",
                   "report": {"scan": {"subnet": "192.168.1.0/24"}}}],
    })
    monkeypatch.setattr(incident_intelligence, "build_behavioural_anomalies", lambda db_path=None: {
        "anomalies": [{"entity": "192.168.1.8", "category": "new_host_observation",
                       "evidence": ["New host responded"], "source": "discovery",
                       "severity": "informational"}],
    })
    monkeypatch.setattr(incident_intelligence, "build_risk_priorities", lambda db_path=None: {
        "priorities": [{"entity": "192.168.1.8", "priority": "low", "score": 10,
                        "score_explanation": ["+10: New host"]}],
    })

    result = incident_intelligence.build_incident_intelligence()

    assert result["available"] is True
    assert result["count"] == 5
    assert {item["event_type"] for item in result["timeline"]} >= {
        "alert_triggered", "diagnostic_outcome", "case_created",
        "current_anomaly", "current_risk_priority",
    }
    assert result["timeline"][-1]["event_type"] == "case_created"


def test_empty_sources_return_empty_timeline(monkeypatch):
    monkeypatch.setattr(incident_intelligence, "get_alert_history", lambda limit=100, db_path=None: {
        "events": [], "active": [],
    })
    monkeypatch.setattr(incident_intelligence, "get_diagnostic_history", lambda limit=100, db_path=None: {
        "records": [],
    })
    monkeypatch.setattr(incident_intelligence, "list_investigation_cases", lambda db_path=None: {
        "cases": [],
    })
    monkeypatch.setattr(incident_intelligence, "build_behavioural_anomalies", lambda db_path=None: {
        "anomalies": [],
    })
    monkeypatch.setattr(incident_intelligence, "build_risk_priorities", lambda db_path=None: {
        "priorities": [],
    })

    result = incident_intelligence.build_incident_intelligence()

    assert result["available"] is False
    assert result["count"] == 0
    assert result["timeline"] == []


def test_timeline_is_limited_and_sorted(monkeypatch):
    monkeypatch.setattr(incident_intelligence, "get_alert_history", lambda limit=100, db_path=None: {
        "events": [
            {"timestamp": "2026-12-01T10:00:00+00:00", "event": "triggered",
             "target": "host-a", "message": "One", "alert_type": "high_latency"},
            {"timestamp": "2026-12-02T10:00:00+00:00", "event": "recovered",
             "target": "host-a", "message": "Two", "alert_type": "high_latency"},
        ], "active": [],
    })
    monkeypatch.setattr(incident_intelligence, "get_diagnostic_history", lambda limit=100, db_path=None: {"records": []})
    monkeypatch.setattr(incident_intelligence, "list_investigation_cases", lambda db_path=None: {"cases": []})
    monkeypatch.setattr(incident_intelligence, "build_behavioural_anomalies", lambda db_path=None: {"anomalies": []})
    monkeypatch.setattr(incident_intelligence, "build_risk_priorities", lambda db_path=None: {"priorities": []})

    result = incident_intelligence.build_incident_intelligence(limit=1)

    assert result["count"] == 1
    assert result["timeline"][0]["event_type"] == "alert_recovered"
