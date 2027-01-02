"""Tests for evidence-based DNS failure diagnosis."""

from app.services.dns_intelligence import record_dns_query_events
from app.services.dns_diagnosis import diagnose_dns_failures


def _event(second, domain, resolver, code):
    minute, sec = divmod(second, 60)
    return {
        "query_name": domain,
        "query_type": "A",
        "response_code": code,
        "resolver_ip": resolver,
        "response_ips": [],
        "queried_at": f"2027-01-01T00:{minute:02d}:{sec:02d}Z",
        "source": "synthetic_test",
    }


def test_identifies_resolver_specific_pattern(tmp_path):
    db = tmp_path / "nexus.db"
    events = []
    for second in range(4):
        for domain in ("alpha.example.test", "beta.example.test"):
            events.append(_event(second, domain, "192.0.2.53", "SERVFAIL"))
            events.append(_event(second, domain, "192.0.2.54", "NOERROR"))
    record_dns_query_events(events, db)
    result = diagnose_dns_failures(db_path=str(db), window_seconds=600)
    assert result["diagnosis"] == "likely_resolver_specific"
    assert result["findings"][0]["type"] == "resolver_specific_failure_pattern"


def test_identifies_domain_specific_pattern(tmp_path):
    db = tmp_path / "nexus.db"
    events = []
    for second in range(4):
        for resolver in ("192.0.2.53", "192.0.2.54"):
            events.append(_event(second, "broken.example.test", resolver, "SERVFAIL"))
            events.append(_event(second, "healthy.example.test", resolver, "NOERROR"))
    record_dns_query_events(events, db)
    result = diagnose_dns_failures(db_path=str(db), window_seconds=600)
    assert result["diagnosis"] == "likely_domain_specific"
    assert result["findings"][0]["type"] == "domain_specific_failure_pattern"


def test_keeps_nxdomain_separate_from_resolver_failure(tmp_path):
    db = tmp_path / "nexus.db"
    events = [
        _event(i, "missing.example.test", "192.0.2.53", "NXDOMAIN")
        for i in range(3)
    ]
    record_dns_query_events(events, db)
    result = diagnose_dns_failures(db_path=str(db), window_seconds=600)
    assert result["diagnosis"] == "negative_dns_answers_observed"
    assert result["finding_count"] == 0


def test_insufficient_samples_are_not_classified_as_healthy(tmp_path):
    db = tmp_path / "nexus.db"
    record_dns_query_events(
        [_event(1, "alpha.example.test", "192.0.2.53", "NOERROR")],
        db,
    )
    result = diagnose_dns_failures(db_path=str(db), window_seconds=600)
    assert result["diagnosis"] == "insufficient_or_inconclusive_evidence"


def test_empty_history_and_invalid_bounds(tmp_path):
    import pytest

    empty = diagnose_dns_failures(db_path=str(tmp_path / "missing.db"))
    assert empty["diagnosis"] == "insufficient_evidence"
    with pytest.raises(ValueError):
        diagnose_dns_failures(limit=0, db_path=str(tmp_path / "nexus.db"))
    with pytest.raises(ValueError):
        diagnose_dns_failures(window_seconds=30, db_path=str(tmp_path / "nexus.db"))
