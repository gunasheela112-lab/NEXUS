"""Tests for evidence-linked cross-layer investigation recommendations."""

from app.services.cross_layer_recommendations import build_cross_layer_recommendations


def test_correlated_sources_generate_relevant_prioritised_steps():
    result = build_cross_layer_recommendations({
        "available": True,
        "evidence_count": 4,
        "correlation_count": 1,
        "source_counts": {"dns_answer": 1, "service_exposure": 1, "security_event": 2},
        "correlations": [{
            "entity": "198.51.100.20",
            "severity": "high",
            "source_count": 3,
            "sources": ["dns_answer", "service_exposure", "security_event"],
            "evidence_count": 4,
        }],
    })
    recommendation = result["recommendations"][0]
    assert result["assessment"] == "correlated_evidence_requires_review"
    assert recommendation["priority"] == "high"
    assert recommendation["checks"] == ["dns", "network_exposure", "security_events"]
    assert any("authoritative" in step for step in recommendation["steps"])
    assert recommendation["execution_mode"] == "guidance_only"
    assert result["attack_confirmed"] is False


def test_health_alert_generates_availability_checks():
    result = build_cross_layer_recommendations({
        "available": True,
        "correlation_count": 1,
        "correlations": [{
            "entity": "192.0.2.15",
            "severity": "warning",
            "sources": ["health_alert", "lan_discovery"],
            "evidence_count": 2,
        }],
    })
    recommendation = result["recommendations"][0]
    assert recommendation["priority"] == "medium"
    assert "availability" in recommendation["checks"]
    assert any("recovery events" in step for step in recommendation["steps"])


def test_uncorrelated_evidence_gets_collection_guidance():
    result = build_cross_layer_recommendations({
        "available": True,
        "evidence_count": 2,
        "correlation_count": 0,
        "source_counts": {"dns_answer": 2},
        "correlations": [],
    })
    assert result["assessment"] == "evidence_coverage_review"
    assert result["recommendation_count"] == 1
    assert result["recommendations"][0]["priority"] == "informational"
    assert "missing or uncorrelated evidence" in " ".join(
        result["recommendations"][0]["steps"]
    )


def test_empty_investigation_does_not_invent_recommendations():
    result = build_cross_layer_recommendations({
        "available": False,
        "evidence_count": 0,
        "correlation_count": 0,
        "source_counts": {},
        "correlations": [],
    })
    assert result["available"] is False
    assert result["recommendation_count"] == 0
    assert result["assessment"] == "insufficient_evidence"


def test_recommendations_are_guidance_only_and_do_not_confirm_attack():
    result = build_cross_layer_recommendations({
        "available": True,
        "correlation_count": 1,
        "correlations": [{
            "entity": "203.0.113.8",
            "severity": "critical",
            "sources": ["security_event", "health_alert"],
            "evidence_count": 2,
        }],
    })
    assert result["recommendations"][0]["priority"] == "high"
    assert result["execution_mode"] == "guidance_only"
    assert result["root_cause_confirmed"] is False
    assert result["attack_confirmed"] is False
    assert any("does not execute" in item for item in result["limitations"])
