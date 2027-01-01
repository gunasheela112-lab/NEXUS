"""Tests for transparent risk prioritisation."""

from app.services import risk


def test_scores_new_host_as_low_priority(monkeypatch):
    monkeypatch.setattr(risk, "build_behavioural_anomalies", lambda db_path=None: {
        "available": True,
        "anomalies": [{
            "entity": "192.168.1.8",
            "category": "new_host_observation",
            "evidence": ["New host responded."],
        }],
    })
    monkeypatch.setattr(risk, "get_discovery_events", lambda db_path=None: {
        "available": True, "events": [],
    })
    monkeypatch.setattr(risk, "build_correlation_analysis", lambda db_path=None: {
        "correlations": [],
    })
    monkeypatch.setattr(risk, "assess_network_events", lambda events: {"findings": []})

    result = risk.build_risk_priorities()

    assert result["priorities"][0]["score"] == 10
    assert result["priorities"][0]["priority"] == "low"


def test_scores_sensitive_new_port_and_correlated_evidence(monkeypatch):
    monkeypatch.setattr(risk, "build_behavioural_anomalies", lambda db_path=None: {
        "available": True,
        "anomalies": [{
            "entity": "192.168.1.20",
            "category": "new_tcp_port_response",
            "evidence": ["TCP port 3389 newly accepted a connection."],
        }],
    })
    monkeypatch.setattr(risk, "get_discovery_events", lambda db_path=None: {
        "available": True, "events": [],
    })
    monkeypatch.setattr(risk, "build_correlation_analysis", lambda db_path=None: {
        "correlations": [{"entity": "192.168.1.20", "sources": ["discovery", "health"]}],
    })
    monkeypatch.setattr(risk, "assess_network_events", lambda events: {"findings": []})

    result = risk.build_risk_priorities()

    item = result["priorities"][0]
    assert item["score"] == 40
    assert item["priority"] == "moderate"
    assert any("Independent observation" in reason for reason in item["score_explanation"])


def test_scores_health_deviation_and_caps_score(monkeypatch):
    monkeypatch.setattr(risk, "build_behavioural_anomalies", lambda db_path=None: {
        "available": True,
        "anomalies": [
            {"entity": "gateway", "category": "health_baseline_deviation",
             "evidence": ["Reachability changed."]},
            {"entity": "192.168.1.2", "category": "new_tcp_port_response",
             "evidence": ["TCP port 23 newly accepted a connection."]},
            {"entity": "192.168.1.2", "category": "new_tcp_port_response",
             "evidence": ["TCP port 3389 newly accepted a connection."]},
        ],
    })
    monkeypatch.setattr(risk, "get_discovery_events", lambda db_path=None: {
        "available": True, "events": [],
    })
    monkeypatch.setattr(risk, "build_correlation_analysis", lambda db_path=None: {
        "correlations": [{"entity": "192.168.1.2", "sources": ["a", "b", "c"]}],
    })
    monkeypatch.setattr(risk, "assess_network_events", lambda events: {"findings": []})

    result = risk.build_risk_priorities()
    host = next(item for item in result["priorities"] if item["entity"] == "192.168.1.2")

    assert host["score"] == 65
    assert host["priority"] == "high"
    assert host["score"] <= 100
    assert result["summary"] == {"high": 1, "moderate": 0, "low": 1}


def test_no_history_returns_empty_priorities(monkeypatch):
    monkeypatch.setattr(risk, "build_behavioural_anomalies", lambda db_path=None: {
        "available": False, "anomalies": [],
    })
    monkeypatch.setattr(risk, "get_discovery_events", lambda db_path=None: {
        "available": False, "events": [],
    })
    monkeypatch.setattr(risk, "build_correlation_analysis", lambda db_path=None: {
        "correlations": [],
    })
    monkeypatch.setattr(risk, "assess_network_events", lambda events: {"findings": []})

    result = risk.build_risk_priorities()

    assert result["available"] is False
    assert result["count"] == 0
    assert result["priorities"] == []
