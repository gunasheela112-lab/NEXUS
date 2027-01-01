"""Tests for DNS query history and threat intelligence."""

import pytest

from app.services.dns_intelligence import (
    analyse_dns_intelligence,
    get_dns_query_history,
    record_dns_query_events,
)
from app.services.threat_intelligence import import_threat_indicators


def dns_event(name="example.com", code="NOERROR", second=0):
    return {
        "query_name": name,
        "query_type": "A",
        "response_code": code,
        "resolver_ip": "192.168.1.1",
        "response_ips": ["93.184.216.34"],
        "queried_at": f"2027-01-01T00:00:{second:02d}Z",
        "source": "test",
    }


def test_records_and_reads_dns_metadata(tmp_path):
    db = tmp_path / "nexus.db"
    result = record_dns_query_events([dns_event("Example.COM.")], db)
    assert result["stored_count"] == 1
    history = get_dns_query_history(db_path=db)
    assert history["events"][0]["query_name"] == "example.com"
    assert history["events"][0]["response_ips"] == ["93.184.216.34"]


def test_matches_domain_threat_indicator(tmp_path):
    db = tmp_path / "nexus.db"
    import_threat_indicators([{
        "indicator_type": "domain",
        "indicator_value": "bad.example",
        "source": "test-feed",
        "confidence": 90,
    }], db)
    record_dns_query_events([dns_event("bad.example")], db)
    result = analyse_dns_intelligence(db)
    assert result["finding_count"] == 1
    assert result["findings"][0]["signal"] == "dns_domain_threat_indicator_match"
    assert result["attack_confirmed"] is False


def test_repeated_nxdomain_is_informational(tmp_path):
    db = tmp_path / "nexus.db"
    record_dns_query_events([dns_event("missing.example", "NXDOMAIN", i) for i in range(5)], db)
    result = analyse_dns_intelligence(db)
    assert result["finding_count"] == 1
    assert result["findings"][0]["priority"] == "informational"


@pytest.mark.parametrize("event", [
    dns_event("bad..example"),
    {**dns_event(), "query_type": "INVALID"},
    {**dns_event(), "response_code": "UNKNOWN"},
    {**dns_event(), "resolver_ip": "not-an-ip"},
    {**dns_event(), "response_ips": ["not-an-ip"]},
    {**dns_event(), "queried_at": "invalid"},
])
def test_rejects_invalid_dns_events(tmp_path, event):
    with pytest.raises(ValueError):
        record_dns_query_events([event], tmp_path / "nexus.db")


def test_empty_oversized_batches_and_invalid_limits_are_rejected(tmp_path):
    with pytest.raises(ValueError):
        record_dns_query_events([], tmp_path / "nexus.db")
    with pytest.raises(ValueError):
        record_dns_query_events([dns_event()] * 501, tmp_path / "nexus.db")
    with pytest.raises(ValueError):
        get_dns_query_history(limit=0, db_path=tmp_path / "nexus.db")
