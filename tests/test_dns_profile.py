"""Tests for descriptive DNS query behaviour profiling."""

from app.services.dns_intelligence import record_dns_query_events
from app.services.dns_profile import profile_dns_query_behaviour


def _event(second, domain, resolver, query_type, code, source="synthetic_test"):
    minute, sec = divmod(second, 60)
    return {
        "query_name": domain,
        "query_type": query_type,
        "response_code": code,
        "resolver_ip": resolver,
        "response_ips": [],
        "queried_at": f"2027-01-01T00:{minute:02d}:{sec:02d}Z",
        "source": source,
    }


def test_profiles_query_types_domains_and_resolvers(tmp_path):
    db = tmp_path / "nexus.db"
    events = [
        _event(1, "alpha.example.test", "192.0.2.53", "A", "NOERROR"),
        _event(2, "alpha.example.test", "192.0.2.53", "AAAA", "NOERROR"),
        _event(3, "beta.example.test", "192.0.2.54", "TXT", "NXDOMAIN"),
        _event(4, "beta.example.test", "192.0.2.54", "A", "SERVFAIL"),
    ]
    record_dns_query_events(events, db)
    result = profile_dns_query_behaviour(db_path=str(db), window_seconds=600)

    assert result["events_analysed"] == 4
    assert result["unique_domains"] == 2
    assert result["unique_resolvers"] == 2
    assert result["query_types"][0]["value"] == "A"
    assert result["top_domains"][0]["value"] == "alpha.example.test"
    assert result["nxdomain_domains"][0]["value"] == "beta.example.test"
    failing = next(
        item
        for item in result["resolver_activity"]
        if item["resolver_ip"] == "192.0.2.54"
    )
    assert failing["error_count"] == 1
    assert failing["error_rate_percent"] == 50.0


def test_profile_excludes_events_outside_window(tmp_path):
    db = tmp_path / "nexus.db"
    events = [
        _event(1, "old.example.test", "192.0.2.53", "A", "NOERROR"),
        _event(500, "new.example.test", "192.0.2.53", "AAAA", "NOERROR"),
    ]
    record_dns_query_events(events, db)
    result = profile_dns_query_behaviour(db_path=str(db), window_seconds=60)
    assert result["events_analysed"] == 1
    assert result["top_domains"][0]["value"] == "new.example.test"


def test_profile_empty_history_and_parameter_bounds(tmp_path):
    import pytest

    result = profile_dns_query_behaviour(db_path=str(tmp_path / "missing.db"))
    assert result["events_analysed"] == 0
    assert result["unique_domains"] == 0
    with pytest.raises(ValueError):
        profile_dns_query_behaviour(limit=0, db_path=str(tmp_path / "nexus.db"))
    with pytest.raises(ValueError):
        profile_dns_query_behaviour(window_seconds=30, db_path=str(tmp_path / "nexus.db"))
