"""Tests for combined DNS intelligence correlation."""

from app.services.dns_intelligence import record_dns_query_events
from app.services.dns_intelligence_correlation import correlate_dns_intelligence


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


def test_correlates_resolver_failure_and_reliability_increase(tmp_path):
    db = tmp_path / "nexus.db"
    events = []
    for second in range(3600, 7200, 300):
        stamp = f"2027-01-01T{second // 3600:02d}:{(second % 3600) // 60:02d}:00Z"
        for domain in ("alpha.example.test", "beta.example.test"):
            events.append(_event(stamp, domain, "192.0.2.53", "NOERROR"))
            events.append(_event(stamp, domain, "192.0.2.54", "NOERROR"))
    for second in range(7200, 10800, 300):
        stamp = f"2027-01-01T{second // 3600:02d}:{(second % 3600) // 60:02d}:00Z"
        for domain in ("alpha.example.test", "beta.example.test"):
            events.append(_event(stamp, domain, "192.0.2.53", "NOERROR"))
            events.append(_event(stamp, domain, "192.0.2.54", "SERVFAIL"))
    record_dns_query_events(events, db)
    result = correlate_dns_intelligence(
        db_path=str(db),
        window_seconds=3600,
    )
    assert result["assessment"] == "multiple_dns_signals_support_resolver_review"
    assert result["corroborated_finding_count"] == 1
    finding = result["corroborated_findings"][0]
    assert finding["resolver_ip"] == "192.0.2.54"
    assert finding["attack_confirmed"] is False
    assert finding["root_cause_confirmed"] is False


def test_empty_dns_history_is_insufficient_evidence(tmp_path):
    result = correlate_dns_intelligence(db_path=str(tmp_path / "missing.db"))
    assert result["assessment"] == "insufficient_evidence"
    assert result["corroborated_finding_count"] == 0


def test_dns_correlation_rejects_invalid_bounds(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        correlate_dns_intelligence(limit=0, db_path=str(tmp_path / "nexus.db"))
    with pytest.raises(ValueError):
        correlate_dns_intelligence(window_seconds=30, db_path=str(tmp_path / "nexus.db"))
