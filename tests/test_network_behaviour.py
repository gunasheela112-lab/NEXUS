"""Tests for unified network behaviour intelligence."""

import pytest

from app.services.discovery_history import record_discovery_observation
from app.services.network_behaviour import build_network_behaviour_intelligence


def event(second, source="192.0.2.10", target="198.51.100.20", port=443):
    return {
        "event_type": "connection_attempt",
        "source_ip": source,
        "target_ip": target,
        "destination_port": port,
        "timestamp": f"2027-01-01T00:00:{second:02d}Z",
    }


def prepare_empty_history(db_path):
    for _ in range(2):
        record_discovery_observation(
            {
                "subnet": "192.0.2.0/24",
                "hosts_checked": 0,
                "hosts": [],
            },
            db_path,
        )


def test_combines_security_events_and_honours_trusted_source_context(tmp_path):
    db = tmp_path / "nexus.db"
    prepare_empty_history(db)
    events = [event(second, port=1000 + second) for second in range(8)]
    result = build_network_behaviour_intelligence(
        events,
        trusted_sources=["192.0.2.10"],
        db_path=db,
    )
    assert result["events_analysed"] == 8
    assert result["expected_activity_count"] == 1
    assert result["active_finding_count"] == 0
    finding = result["findings"][0]
    assert finding["priority"] == "expected_activity"
    assert finding["suppressed_from_priority"] is True


def test_untrusted_source_pattern_remains_active(tmp_path):
    db = tmp_path / "nexus.db"
    prepare_empty_history(db)
    events = [event(second, port=1000 + second) for second in range(8)]
    result = build_network_behaviour_intelligence(events, db_path=db)
    assert result["active_finding_count"] == 1
    assert result["findings"][0]["priority"] == "moderate"


def test_invalid_trusted_source_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="Invalid trusted source"):
        build_network_behaviour_intelligence(
            [event(0)],
            ["not-an-ip"],
            db_path=tmp_path / "nexus.db",
        )


def test_trusted_source_does_not_change_attack_verdict_or_persist_event_batch(tmp_path):
    db = tmp_path / "nexus.db"
    prepare_empty_history(db)
    events = [event(second, port=1000 + second) for second in range(8)]
    result = build_network_behaviour_intelligence(
        events,
        trusted_sources=["192.0.2.10"],
        db_path=db,
    )
    assert result["attack_confirmed"] is False
    assert "192.0.2.10" not in str(result["source_availability"])
