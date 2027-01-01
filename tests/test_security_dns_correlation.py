"""Tests for privacy-conscious DNS and security-event correlation."""

import pytest

from app.services.dns_intelligence import record_dns_query_events
from app.services.security_dns_correlation import correlate_security_events_with_dns
from app.services.threat_intelligence import import_threat_indicators


def security_event(source, target, timestamp, event_type="connection_attempt"):
    return {
        "event_type": event_type,
        "source_ip": source,
        "target_ip": target,
        "timestamp": timestamp,
        "username": "synthetic-user-must-not-be-returned",
    }


def dns_event(query_name, response_ip, timestamp):
    return {
        "query_name": query_name,
        "query_type": "A",
        "response_code": "NOERROR",
        "resolver_ip": "192.0.2.53",
        "response_ips": [response_ip],
        "queried_at": timestamp,
        "source": "synthetic-test-fixture",
    }


def test_correlates_event_target_with_recent_dns_answer(tmp_path):
    db = tmp_path / "nexus.db"
    record_dns_query_events(
        [dns_event("service.example.test", "198.51.100.20", "2027-01-01T10:00:00Z")],
        db,
    )
    result = correlate_security_events_with_dns(
        [security_event(
            "192.0.2.10",
            "198.51.100.20",
            "2027-01-01T10:02:00Z",
        )],
        db,
    )
    assert result["correlation_count"] == 1
    match = result["correlations"][0]
    assert match["matched_field"] == "target_ip"
    assert match["query_name"] == "service.example.test"
    assert match["elapsed_seconds"] == 120
    assert match["attack_confirmed"] is False


def test_ignores_dns_answer_outside_five_minute_window(tmp_path):
    db = tmp_path / "nexus.db"
    record_dns_query_events(
        [dns_event("service.example.test", "198.51.100.20", "2027-01-01T10:00:00Z")],
        db,
    )
    result = correlate_security_events_with_dns(
        [security_event(
            "192.0.2.10",
            "198.51.100.20",
            "2027-01-01T10:06:00Z",
        )],
        db,
    )
    assert result["correlation_count"] == 0


def test_marks_locally_imported_domain_indicator_match(tmp_path):
    db = tmp_path / "nexus.db"
    record_dns_query_events(
        [dns_event("watch.example.test", "198.51.100.30", "2027-01-01T10:00:00Z")],
        db,
    )
    import_threat_indicators(
        [{
            "indicator_type": "domain",
            "indicator_value": "watch.example.test",
            "source": "Synthetic Test Feed",
            "confidence": 80,
        }],
        db,
    )
    result = correlate_security_events_with_dns(
        [security_event(
            "192.0.2.10",
            "198.51.100.30",
            "2027-01-01T10:01:00Z",
        )],
        db,
    )
    assert result["correlations"][0]["domain_indicator_match"] is True
    assert result["correlations"][0]["priority"] == "review"


def test_does_not_return_usernames_or_retain_submitted_events(tmp_path):
    db = tmp_path / "nexus.db"
    result = correlate_security_events_with_dns(
        [security_event(
            "192.0.2.10",
            "198.51.100.20",
            "2027-01-01T10:01:00Z",
        )],
        db,
    )
    assert "synthetic-user-must-not-be-returned" not in str(result)
    assert result["correlation_count"] == 0
    assert not db.exists()


def test_rejects_invalid_security_event_batch(tmp_path):
    with pytest.raises(ValueError):
        correlate_security_events_with_dns(
            [{
                "event_type": "authentication_failure",
                "source_ip": "not-an-ip",
                "timestamp": "2027-01-01T10:00:00Z",
            }],
            tmp_path / "nexus.db",
        )
