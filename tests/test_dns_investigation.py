"""Tests for evidence-linked DNS investigation recommendations."""

from app.services.dns_intelligence import record_dns_query_events
from app.services.dns_investigation import build_dns_investigation_recommendations


def _event(timestamp, domain, resolver, code):
    return {
        "query_name": domain,
        "query_type": "A",
        "response_code": code,
        "resolver_ip": resolver,
        "response_ips": [],
        "queried_at": timestamp,
        "source": "synthetic_test",
    }


def test_recommends_resolver_checks_for_cross_domain_failure(tmp_path):
    db = tmp_path / "nexus.db"
    events = []
    for domain in ("alpha.example.test", "beta.example.test"):
        for second in (0, 60, 120):
            stamp = f"2027-01-01T00:{second // 60:02d}:00Z"
            events.append(_event(stamp, domain, "192.0.2.53", "NOERROR"))
            events.append(_event(stamp, domain, "192.0.2.54", "SERVFAIL"))
    record_dns_query_events(events, db)
    result = build_dns_investigation_recommendations(
        db_path=str(db),
        window_seconds=600,
    )
    assert result["available"] is True
    assert result["execution_mode"] == "guidance_only"
    assert any(
        item["category"] == "resolver_configuration_or_path"
        for item in result["recommendations"]
    )
    assert result["attack_confirmed"] is False


def test_empty_history_returns_evidence_collection_guidance(tmp_path):
    result = build_dns_investigation_recommendations(
        db_path=str(tmp_path / "missing.db")
    )
    assert result["available"] is False
    assert result["recommendation_count"] == 1
    assert result["recommendations"][0]["category"] == "evidence_collection"
    assert result["execution_mode"] == "guidance_only"


def test_dns_recommendations_validate_bounds(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        build_dns_investigation_recommendations(
            limit=0,
            db_path=str(tmp_path / "nexus.db"),
        )
