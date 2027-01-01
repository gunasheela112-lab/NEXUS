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


def test_dns_query_rate_requires_a_60_second_burst(tmp_path):
    db = tmp_path / "nexus.db"
    events = [
        dns_event("busy.example", "NOERROR", second)
        for second in range(20)
    ]
    record_dns_query_events(events, db)
    result = analyse_dns_intelligence(db)
    assert any(
        item["signal"] == "high_dns_query_rate"
        for item in result["findings"]
    )


def test_dns_queries_spread_over_time_do_not_form_a_burst(tmp_path):
    db = tmp_path / "nexus.db"
    events = [
        {
            **dns_event("slow.example", "NOERROR", 0),
            "queried_at": f"2027-01-01T00:{minute:02d}:00Z",
        }
        for minute in range(20)
    ]
    record_dns_query_events(events, db)
    result = analyse_dns_intelligence(db)
    assert not any(
        item["signal"] == "high_dns_query_rate"
        for item in result["findings"]
    )


def test_resolver_error_burst_is_reported(tmp_path):
    db = tmp_path / "nexus.db"
    events = [
        dns_event("service.example", "SERVFAIL", second)
        for second in range(5)
    ]
    record_dns_query_events(events, db)
    result = analyse_dns_intelligence(db)
    finding = next(
        item for item in result["findings"]
        if item["signal"] == "dns_resolver_error_burst"
    )
    assert finding["event_count"] == 5
    assert finding["attack_confirmed"] is False

def test_long_high_entropy_dns_label_is_flagged_for_review(tmp_path):
    db = tmp_path / "nexus.db"
    label = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0"
    record_dns_query_events([dns_event(f"{label}.example.test")], db)
    result = analyse_dns_intelligence(db)
    finding = next(
        item for item in result["findings"]
        if item["signal"] == "long_high_entropy_dns_label"
    )
    assert finding["label_length"] == len(label)
    assert finding["priority"] == "review"
    assert finding["attack_confirmed"] is False


def test_long_low_entropy_dns_label_is_not_flagged(tmp_path):
    db = tmp_path / "nexus.db"
    label = "a" * 48
    record_dns_query_events([dns_event(f"{label}.example.test")], db)
    result = analyse_dns_intelligence(db)
    assert not any(
        item["signal"] == "long_high_entropy_dns_label"
        for item in result["findings"]
    )


def test_txt_query_burst_is_flagged_within_sixty_seconds(tmp_path):
    db = tmp_path / "nexus.db"
    events = [
        {
            **dns_event("records.example.test", "NOERROR", second),
            "query_type": "TXT",
        }
        for second in range(10)
    ]
    record_dns_query_events(events, db)
    result = analyse_dns_intelligence(db)
    finding = next(
        item for item in result["findings"]
        if item["signal"] == "dns_txt_query_burst"
    )
    assert finding["event_count"] == 10
    assert finding["priority"] == "review"
    assert finding["attack_confirmed"] is False


def test_txt_queries_spread_over_time_do_not_form_a_burst(tmp_path):
    db = tmp_path / "nexus.db"
    events = [
        {
            **dns_event("records.example.test", "NOERROR", 0),
            "query_type": "TXT",
            "queried_at": f"2027-01-01T00:{minute:02d}:00Z",
        }
        for minute in range(10)
    ]
    record_dns_query_events(events, db)
    result = analyse_dns_intelligence(db)
    assert not any(
        item["signal"] == "dns_txt_query_burst"
        for item in result["findings"]
    )
