"""Tests for persistent DNS investigation cases."""

import sqlite3

import pytest

from app.services.dns_intelligence import record_dns_query_events
from app.services.dns_investigation_cases import (
    create_dns_investigation_case,
    get_dns_case_activity,
    list_dns_investigation_cases,
    record_dns_case_activity,
    update_dns_investigation_case_status,
)


def _seed_dns(path):
    events = []
    for minute in range(6):
        stamp = f"2027-01-01T00:{minute:02d}:00Z"
        events.append({
            "query_name": "alpha.example.test",
            "query_type": "A",
            "response_code": "SERVFAIL" if minute >= 3 else "NOERROR",
            "resolver_ip": "192.0.2.53",
            "response_ips": [],
            "queried_at": stamp,
            "source": "synthetic_test",
        })
    record_dns_query_events(events, path)


def test_dns_case_captures_evidence_and_guidance(tmp_path):
    db = tmp_path / "nexus.db"
    _seed_dns(db)
    case = create_dns_investigation_case("  DNS resolver review  ", "  Check logs  ", db_path=db)
    result = list_dns_investigation_cases(db)
    saved = result["cases"][0]
    assert case["title"] == "DNS resolver review"
    assert case["status"] == "open"
    assert result["count"] == 1
    assert saved["evidence"]["events_analysed"] == 6
    assert "recommendations" in saved
    assert saved["recommendations"]["execution_mode"] == "guidance_only"


def test_dns_case_requires_imported_observations(tmp_path):
    with pytest.raises(ValueError, match="Imported DNS observations"):
        create_dns_investigation_case("No DNS data", db_path=tmp_path / "missing.db")


def test_dns_case_status_and_activity_are_tracked(tmp_path):
    db = tmp_path / "nexus.db"
    _seed_dns(db)
    case = create_dns_investigation_case("DNS review", db_path=db)
    update_dns_investigation_case_status(case["id"], "acknowledged", db)
    record_dns_case_activity(case["id"], "Compared resolver logs.", db)
    history = get_dns_case_activity(case["id"], db)
    assert history["count"] == 3
    assert [item["activity_type"] for item in history["activities"]] == [
        "case_created", "status_changed", "analyst_note"
    ]
    assert list_dns_investigation_cases(db)["cases"][0]["status"] == "acknowledged"


def test_dns_case_activity_is_append_only(tmp_path):
    db = tmp_path / "nexus.db"
    _seed_dns(db)
    case = create_dns_investigation_case("DNS review", db_path=db)
    with sqlite3.connect(db) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE dns_investigation_case_activity SET detail = 'changed' WHERE case_id = ?",
                (case["id"],),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM dns_investigation_case_activity WHERE case_id = ?",
                (case["id"],),
            )


def test_dns_case_rejects_invalid_status_and_missing_case(tmp_path):
    db = tmp_path / "nexus.db"
    _seed_dns(db)
    case = create_dns_investigation_case("DNS review", db_path=db)
    with pytest.raises(ValueError, match="Status must be"):
        update_dns_investigation_case_status(case["id"], "blocked", db)
    with pytest.raises(LookupError, match="not found"):
        record_dns_case_activity(999, "Note", db)
