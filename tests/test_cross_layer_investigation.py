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
    assert result["collection_batch"]["evidence_items_with_provenance"] == 3
    for item in correlation["evidence"]:
        provenance = item["collection_provenance"]
        assert provenance["source_identity_category"] == item["source"]
        assert provenance["source_authenticity"] == "not_verified"
        verification = provenance["source_verification"]
        assert verification["verification_status"] == "not_verified"
        assert verification["trusted_source"] is False
        assert provenance["source_registry_match"]["trust_status"] in {
            "registry_unavailable", "source_identity_not_provided", "source_not_registered"
        }
        assert provenance["source_registry_match"]["trusted_source"] is False
        assert provenance["record_integrity"] == "not_checked"
        assert provenance["collection_method"]
        assert provenance["collected_at"]
        assert provenance["timestamp_interpretation"] == (
            "source_observation_time" if item.get("timestamp")
            else "observation_time_not_available"
        )
    assert result["source_verification"]["evidence_items_assessed"] == 3
    assert result["source_verification"]["verified_evidence_items"] == 0
    assert result["source_verification"]["trusted_source_categories"] == []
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
    assert result["collection_batch"]["evidence_items_with_provenance"] == 2
    assert result["correlation_count"] == 0
    assert result["attack_confirmed"] is False


def test_cross_layer_investigation_rejects_oversized_event_batch():
    import pytest

    with pytest.raises(ValueError, match="maximum of 500"):
        build_cross_layer_investigation([{}] * 501)
