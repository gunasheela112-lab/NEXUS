"""Tests for behavioural anomaly intelligence."""

from app.services import anomalies


def test_reports_new_host_and_new_port_observations(monkeypatch):
    monkeypatch.setattr(anomalies, "get_discovery_events", lambda db_path=None: {
        "available": True,
        "events": [
            {"type": "host_newly_observed", "ip_address": "192.168.1.40",
             "message": "Host responded in the latest scan."},
            {"type": "host_ports_changed", "ip_address": "192.168.1.20",
             "added_ports": [22, 445]},
        ],
    })
    monkeypatch.setattr(anomalies, "analyse_network_baselines", lambda db_path=None: {
        "available": False, "targets": [],
    })

    result = anomalies.build_behavioural_anomalies()

    assert result["count"] == 2
    assert {item["category"] for item in result["anomalies"]} == {
        "new_host_observation", "new_tcp_port_response",
    }
    port_signal = next(item for item in result["anomalies"]
                       if item["category"] == "new_tcp_port_response")
    assert "TCP port 22" in " ".join(port_signal["evidence"])
    assert port_signal["severity"] == "review"


def test_reports_health_baseline_deviation(monkeypatch):
    monkeypatch.setattr(anomalies, "get_discovery_events", lambda db_path=None: {
        "available": False, "events": [],
    })
    monkeypatch.setattr(anomalies, "analyse_network_baselines", lambda db_path=None: {
        "available": True,
        "targets": [{
            "name": "Gateway", "deviation_detected": True,
            "reasons": ["Latest connectivity check failed."],
        }],
    })

    result = anomalies.build_behavioural_anomalies()

    assert result["count"] == 1
    assert result["anomalies"][0]["category"] == "health_baseline_deviation"
    assert result["anomalies"][0]["entity"] == "Gateway"


def test_no_anomalies_for_normal_observations(monkeypatch):
    monkeypatch.setattr(anomalies, "get_discovery_events", lambda db_path=None: {
        "available": True, "events": [],
    })
    monkeypatch.setattr(anomalies, "analyse_network_baselines", lambda db_path=None: {
        "available": True,
        "targets": [{"name": "Gateway", "deviation_detected": False, "reasons": []}],
    })

    result = anomalies.build_behavioural_anomalies()

    assert result["available"] is True
    assert result["count"] == 0
    assert result["anomalies"] == []


def test_handles_missing_history(monkeypatch):
    monkeypatch.setattr(anomalies, "get_discovery_events", lambda db_path=None: {
        "available": False, "events": [],
    })
    monkeypatch.setattr(anomalies, "analyse_network_baselines", lambda db_path=None: {
        "available": False, "targets": [],
    })

    result = anomalies.build_behavioural_anomalies()

    assert result["available"] is False
    assert result["count"] == 0
    assert result["sources_available"] == {
        "discovery_comparison": False, "health_baseline": False,
    }


def test_sorts_signals_by_severity_then_entity(monkeypatch):
    monkeypatch.setattr(anomalies, "get_discovery_events", lambda db_path=None: {
        "available": True,
        "events": [
            {"type": "host_newly_observed", "ip_address": "192.168.1.10"},
            {"type": "host_ports_changed", "ip_address": "192.168.1.30",
             "added_ports": [23]},
        ],
    })
    monkeypatch.setattr(anomalies, "analyse_network_baselines", lambda db_path=None: {
        "available": False, "targets": [],
    })

    result = anomalies.build_behavioural_anomalies()

    assert result["anomalies"][0]["severity"] == "review"
    assert result["anomalies"][1]["severity"] == "informational"
