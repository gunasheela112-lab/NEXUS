"""Tests for passive security event analysis."""

import pytest

from app.services.security_event_intelligence import analyse_security_events


def event(event_type, source, target, timestamp, port=None):
    return {
        "event_type": event_type,
        "source_ip": source,
        "target_ip": target,
        "timestamp": timestamp,
        "destination_port": port,
    }


def test_repeated_authentication_failures_are_flagged():
    events = [
        event("authentication_failure", "192.0.2.10", "198.51.100.20",
              f"2027-01-01T00:00:{second:02d}Z")
        for second in range(5)
    ]
    result = analyse_security_events(events)
    assert result["finding_count"] == 1
    assert result["findings"][0]["signal"] == "repeated_authentication_failures"
    assert result["attack_confirmed"] is False


def test_many_ports_against_one_target_in_one_minute_are_scan_like():
    events = [
        event("connection_attempt", "192.0.2.10", "198.51.100.20",
              f"2027-01-01T00:00:{second:02d}Z", 1000 + second)
        for second in range(8)
    ]
    result = analyse_security_events(events)
    finding = next(
        item for item in result["findings"]
        if item["signal"] == "port_scan_like_connection_pattern"
    )
    assert len(finding["distinct_destination_ports"]) == 8
    assert finding["window_seconds"] <= 60


def test_ports_spread_over_time_do_not_form_a_scan_pattern():
    events = [
        event("connection_attempt", "192.0.2.10", "198.51.100.20",
              f"2027-01-01T00:{minute:02d}:00Z", 1000 + minute)
        for minute in range(8)
    ]
    result = analyse_security_events(events)
    assert not any(
        item["signal"] == "port_scan_like_connection_pattern"
        for item in result["findings"]
    )


def test_broad_target_pattern_requires_short_window():
    events = [
        event("connection_attempt", "192.0.2.10", f"198.51.100.{number}",
              f"2027-01-01T00:00:{number:02d}Z", 443)
        for number in range(1, 9)
    ]
    result = analyse_security_events(events)
    assert any(
        item["signal"] == "broad_target_connection_pattern"
        for item in result["findings"]
    )


def test_repeated_connection_burst_is_flagged():
    events = [
        event("connection_attempt", "192.0.2.10", "198.51.100.20",
              f"2027-01-01T00:00:{second:02d}Z", 443)
        for second in range(10)
    ]
    result = analyse_security_events(events)
    finding = next(
        item for item in result["findings"]
        if item["signal"] == "repeated_connection_attempt_burst"
    )
    assert finding["event_count"] == 10
    assert finding["destination_port"] == 443


def test_connection_attempts_spread_over_time_do_not_form_a_burst():
    events = [
        event("connection_attempt", "192.0.2.10", "198.51.100.20",
              f"2027-01-01T00:{minute:02d}:00Z", 443)
        for minute in range(10)
    ]
    result = analyse_security_events(events)
    assert not any(
        item["signal"] == "repeated_connection_attempt_burst"
        for item in result["findings"]
    )


def test_below_threshold_does_not_create_finding():
    events = [
        event("authentication_failure", "192.0.2.10", "198.51.100.20",
              f"2027-01-01T00:00:{second:02d}Z")
        for second in range(4)
    ]
    assert analyse_security_events(events)["finding_count"] == 0


def test_invalid_ip_timestamp_port_and_event_type_are_rejected():
    with pytest.raises(ValueError):
        analyse_security_events([
            event("authentication_failure", "not-an-ip", None, "2027-01-01T00:00:00Z")
        ])
    with pytest.raises(ValueError):
        analyse_security_events([
            event("authentication_failure", "192.0.2.1", None, "invalid")
        ])
    with pytest.raises(ValueError):
        analyse_security_events([
            event("connection_attempt", "192.0.2.1", None, "2027-01-01T00:00:00Z", 70000)
        ])
    with pytest.raises(ValueError):
        analyse_security_events([
            event("unknown", "192.0.2.1", None, "2027-01-01T00:00:00Z")
        ])


def test_empty_and_oversized_batches_are_rejected():
    with pytest.raises(ValueError):
        analyse_security_events([])
    with pytest.raises(ValueError):
        analyse_security_events([{}] * 501)



def test_findings_include_confidence_basis_and_benign_explanations():
    events = [
        event("authentication_failure", "192.0.2.10", "198.51.100.20",
              f"2027-01-01T00:00:{second:02d}Z")
        for second in range(5)
    ]
    finding = analyse_security_events(events)["findings"][0]
    assert finding["confidence"] == "low"
    assert finding["confidence_basis"]
    assert finding["benign_explanations"]
    assert "attack_confirmed" not in finding
