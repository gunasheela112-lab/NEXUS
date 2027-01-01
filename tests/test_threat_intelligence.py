"""Tests for threat indicator storage and local matching."""


import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from app.services.threat_intelligence import (
    get_threat_indicators,
    import_threat_indicators,
    match_threat_indicators,
    match_threat_indicators_against_events,
)


def test_import_normalises_and_lists_public_ip_and_domain(tmp_path):
    db = tmp_path / "nexus.db"
    result = import_threat_indicators([
        {"indicator_type": "ip", "indicator_value": "8.8.8.8", "source": "Test Feed"},
        {"indicator_type": "domain", "indicator_value": "Example.COM.", "source": "Test Feed"},
    ], db)
    assert result["imported_count"] == 2
    listed = get_threat_indicators(db)
    assert listed["count"] == 2
    assert {item["indicator_value"] for item in listed["indicators"]} == {"8.8.8.8", "example.com"}


@pytest.mark.parametrize("item", [
    {"indicator_type": "ip", "indicator_value": "192.168.1.1", "source": "feed"},
    {"indicator_type": "ip", "indicator_value": "not-an-ip", "source": "feed"},
    {"indicator_type": "domain", "indicator_value": "-invalid.example", "source": "feed"},
    {"indicator_type": "other", "indicator_value": "x", "source": "feed"},
    {"indicator_type": "ip", "indicator_value": "8.8.8.8", "source": ""},
    {"indicator_type": "ip", "indicator_value": "8.8.8.8", "source": "feed", "confidence": 101},
    {"indicator_type": "ip", "indicator_value": "8.8.8.8", "source": "feed", "reference_url": "http://bad.test"},
])
def test_invalid_indicator_is_rejected(tmp_path, item):
    with pytest.raises(ValueError):
        import_threat_indicators([item], tmp_path / "nexus.db")


def test_import_upserts_same_source_indicator(tmp_path):
    db = tmp_path / "nexus.db"
    item = {
        "indicator_type": "ip",
        "indicator_value": "8.8.8.8",
        "source": "Feed",
        "confidence": 40,
    }
    import_threat_indicators([item], db)
    item["confidence"] = 90
    import_threat_indicators([item], db)
    assert get_threat_indicators(db)["count"] == 1
    assert get_threat_indicators(db)["indicators"][0]["confidence"] == 90


def test_expired_indicators_are_not_active(tmp_path):
    db = tmp_path / "nexus.db"
    expired = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    import_threat_indicators([{
        "indicator_type": "ip", "indicator_value": "8.8.8.8",
        "source": "Feed", "expires_at": expired,
    }], db)
    assert get_threat_indicators(db)["count"] == 0


def test_matches_ip_only_against_latest_discovery_scan(tmp_path):
    db = tmp_path / "nexus.db"
    with sqlite3.connect(db) as connection:
        connection.execute(
            "CREATE TABLE discovery_scans (id INTEGER PRIMARY KEY, timestamp TEXT, subnet TEXT)"
        )
        connection.execute(
            "CREATE TABLE discovery_observations ("
            "id INTEGER PRIMARY KEY, scan_id INTEGER, ip_address TEXT)"
        )
        connection.execute(
            "INSERT INTO discovery_scans VALUES "
            "(1, '2027-01-01T00:00:00Z', '192.168.1.0/24')"
        )
        connection.execute("INSERT INTO discovery_observations VALUES (1, 1, '8.8.8.8')")
    import_threat_indicators([
        {"indicator_type": "ip", "indicator_value": "8.8.8.8", "source": "Test Feed"},
        {"indicator_type": "domain", "indicator_value": "bad.example", "source": "Test Feed"},
    ], db)
    result = match_threat_indicators(db)
    assert result["count"] == 1
    assert result["matches"][0]["observed_ip"] == "8.8.8.8"
    assert result["attack_confirmed"] is False


def test_match_without_scan_is_unavailable(tmp_path):
    db = tmp_path / "nexus.db"
    import_threat_indicators([
        {"indicator_type": "ip", "indicator_value": "8.8.8.8", "source": "Feed"},
    ], db)
    assert match_threat_indicators(db)["available"] is False


def test_matches_imported_public_ip_against_supplied_security_events(tmp_path):
    db = tmp_path / "nexus.db"
    import_threat_indicators([{
        "indicator_type": "ip",
        "indicator_value": "8.8.8.8",
        "source": "Test Feed",
        "confidence": 85,
    }], db)
    result = match_threat_indicators_against_events([
        {"source_ip": "8.8.8.8", "target_ip": "192.168.1.10"},
        {"source_ip": "192.168.1.20", "target_ip": "192.168.1.30"},
    ], db)
    assert result["count"] == 1
    assert result["matches"][0]["matched_field"] == "source_ip"
    assert result["attack_confirmed"] is False


def test_event_matching_rejects_invalid_and_oversized_batches(tmp_path):
    with pytest.raises(ValueError):
        match_threat_indicators_against_events([{"source_ip": "not-an-ip"}], tmp_path / "nexus.db")
    with pytest.raises(ValueError):
        match_threat_indicators_against_events([{}] * 501, tmp_path / "nexus.db")
