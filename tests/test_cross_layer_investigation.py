"""Tests for unified cross-layer investigation evidence joins."""

from app.services.cross_layer_investigation import build_cross_layer_investigation


def test_cross_layer_investigation_correlates_shared_synthetic_ip(monkeypatch):
    from app.services import cross_layer_investigation as module

    monkeypatch.setattr(
        module,
        "get_dns_query_history",
        lambda **kwargs: {
            "count": 1,
            "events": [
                {
                    "response_ips": ["198.51.100.20"],
                    "queried_at": "2027-01-01T00:00:00Z",
                }
            ],
        },
    )
    monkeypatch.setattr(
        module,
        "get_discovery_events",
        lambda **kwargs: {
            "available": True,
            "count": 1,
            "events": [{"ip_address": "198.51.100.20", "type": "host_ports_changed"}],
        },
    )
    monkeypatch.setattr(
        module,
        "build_service_exposure_intelligence",
        lambda **kwargs: {
            "available": True,
            "count": 1,
            "findings": [
                {
                    "entity": "198.51.100.20",
                    "signal": "new_service_exposure",
                    "priority": "high",
                }
            ],
        },
    )
    monkeypatch.setattr(
        module,
        "get_alert_history",
        lambda **kwargs: {"active": [], "active_count": 0},
    )
    result = build_cross_layer_investigation()
    assert result["correlation_count"] == 1
    correlation = result["correlations"][0]
    assert correlation["entity"] == "198.51.100.20"
    assert correlation["sources"] == ["dns_answer", "lan_discovery", "service_exposure"]
    assert result["attack_confirmed"] is False


def test_cross_layer_investigation_includes_supplied_security_patterns(monkeypatch):
    from app.services import cross_layer_investigation as module

    monkeypatch.setattr(
        module,
        "get_dns_query_history",
        lambda **kwargs: {"count": 0, "events": []},
    )
    monkeypatch.setattr(
        module,
        "get_discovery_events",
        lambda **kwargs: {"available": False, "count": 0, "events": []},
    )
    monkeypatch.setattr(
        module,
        "build_service_exposure_intelligence",
        lambda **kwargs: {"available": False, "count": 0, "findings": []},
    )
    monkeypatch.setattr(
        module,
        "get_alert_history",
        lambda **kwargs: {"active": [], "active_count": 0},
    )
    events = [
        {
            "event_type": "authentication_failure",
            "source_ip": "192.0.2.10",
            "target_ip": "198.51.100.20",
            "timestamp": f"2027-01-01T00:00:{second:02d}Z",
        }
        for second in range(5)
    ]
    result = build_cross_layer_investigation(events)
    assert result["security_event_summary"]["finding_count"] == 1
    assert result["correlation_count"] == 0
    assert result["attack_confirmed"] is False


def test_cross_layer_investigation_rejects_oversized_event_batch():
    import pytest

    with pytest.raises(ValueError, match="maximum of 500"):
        build_cross_layer_investigation([{}] * 501)
