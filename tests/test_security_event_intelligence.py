"""Tests for passive security event analysis."""

# ruff: noqa: E501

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
        event("authentication_failure", "192.168.1.10", "192.168.1.20",
              f"2027-01-01T00:00:{second:02d}Z")
        for second in range(5)
    ]
    result = analyse_security_events(events)
    assert result["finding_count"] == 1
    assert result["findings"][0]["signal"] == "repeated_authentication_failures"
    assert result["attack_confirmed"] is False


def test_many_ports_against_one_target_is_scan_like():
    events = [
        event("connection_attempt", "192.168.1.10", "192.168.1.20",
              f"2027-01-01T00:00:{second:02d}Z", 20 + second)
        for second in range(8)
    ]
    result = analyse_security_events(events)
    assert result["findings"][0]["signal"] == "port_scan_like_connection_pattern"
    assert len(result["findings"][0]["distinct_destination_ports"]) == 8


def test_broad_target_pattern_is_reported():
    events = [
        event("connection_attempt", "192.168.1.10", f"192.168.1.{number}",
              f"2027-01-01T00:00:{number:02d}Z", 443)
        for number in range(1, 9)
    ]
    result = analyse_security_events(events)
    assert any(
        item["signal"] == "broad_target_connection_pattern"
        for item in result["findings"]
    )


def test_below_threshold_does_not_create_finding():
    events = [
        event("authentication_failure", "192.168.1.10", "192.168.1.20",
              f"2027-01-01T00:00:{second:02d}Z")
        for second in range(4)
    ]
    assert analyse_security_events(events)["finding_count"] == 0


def test_invalid_ip_timestamp_port_and_event_type_are_rejected():
    with pytest.raises(ValueError):
        analyse_security_events([event("authentication_failure", "not-an-ip", None, "2027-01-01T00:00:00Z")])
    with pytest.raises(ValueError):
        analyse_security_events([event("authentication_failure", "192.168.1.1", None, "invalid")])
    with pytest.raises(ValueError):
        analyse_security_events([event("connection_attempt", "192.168.1.1", None, "2027-01-01T00:00:00Z", 70000)])
    with pytest.raises(ValueError):
        analyse_security_events([event("unknown", "192.168.1.1", None, "2027-01-01T00:00:00Z")])


def test_empty_and_oversized_batches_are_rejected():
    with pytest.raises(ValueError):
        analyse_security_events([])
    with pytest.raises(ValueError):
        analyse_security_events([{}] * 501)
