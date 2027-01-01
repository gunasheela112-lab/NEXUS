"""Tests for append-only investigation case activity."""

import sqlite3

import pytest

from app.services.case_activity import get_case_activity, record_case_activity


def _case_database(path):
    with sqlite3.connect(path) as connection:
        connection.execute(
            """CREATE TABLE investigation_cases (
                id INTEGER PRIMARY KEY, title TEXT, notes TEXT, status TEXT,
                created_at TEXT, updated_at TEXT, report_json TEXT
            )"""
        )
        connection.execute(
            "INSERT INTO investigation_cases VALUES (1, ?, ?, ?, ?, ?, ?)",
            ("Test case", "", "open", "2027-01-01T00:00:00+00:00",
             "2027-01-01T00:00:00+00:00", "{}"),
        )


def test_case_activity_is_appended_in_order(tmp_path):
    database = tmp_path / "nexus.db"
    _case_database(database)

    first = record_case_activity(1, "analyst_note", "Checked asset register.", database)
    second = record_case_activity(1, "status_changed", "Status set to acknowledged.", database)
    history = get_case_activity(1, database)

    assert first["id"] == 1
    assert second["id"] == 2
    assert history["count"] == 2
    assert [item["activity_type"] for item in history["activities"]] == [
        "analyst_note", "status_changed"
    ]


def test_case_activity_rejects_empty_or_oversized_detail(tmp_path):
    database = tmp_path / "nexus.db"
    _case_database(database)

    with pytest.raises(ValueError, match="cannot be empty"):
        record_case_activity(1, "analyst_note", "   ", database)
    with pytest.raises(ValueError, match="2000 characters"):
        record_case_activity(1, "analyst_note", "x" * 2001, database)


def test_case_activity_returns_not_found_for_missing_case(tmp_path):
    database = tmp_path / "nexus.db"
    _case_database(database)

    with pytest.raises(LookupError, match="not found"):
        record_case_activity(99, "analyst_note", "Review.", database)
    with pytest.raises(LookupError, match="not found"):
        get_case_activity(99, database)


def test_missing_database_returns_not_found(tmp_path):
    with pytest.raises(LookupError, match="not found"):
        get_case_activity(1, tmp_path / "missing.db")
