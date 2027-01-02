"""Tests for append-only analyst review history of anomaly signals."""

import pytest

from app.services.signal_reviews import get_signal_review_history, record_signal_review


def test_reviews_are_append_only_and_latest_disposition_is_exposed(tmp_path):
    database = tmp_path / "nexus.db"
    first = record_signal_review(
        "192.0.2.10", "new_tcp_port_response", "authorised_discovery_history",
        "needs_investigation", "Check asset ownership.", database,
    )
    second = record_signal_review(
        "192.0.2.10", "new_tcp_port_response", "authorised_discovery_history",
        "expected_activity", "Approved maintenance window.", database,
    )

    history = get_signal_review_history(db_path=database)

    assert first["id"] == 1
    assert second["id"] == 2
    assert history["count"] == 2
    assert len(history["reviews"]) == 2
    assert history["latest_by_signal"][0]["disposition"] == "expected_activity"


def test_different_signal_keys_keep_separate_review_histories(tmp_path):
    database = tmp_path / "nexus.db"
    record_signal_review("192.0.2.10", "new_host", "discovery",
                         "expected_activity", db_path=database)
    record_signal_review("192.0.2.11", "new_host", "discovery",
                         "needs_investigation", db_path=database)

    history = get_signal_review_history(db_path=database)

    assert len(history["latest_by_signal"]) == 2


def test_invalid_review_values_are_rejected(tmp_path):
    database = tmp_path / "nexus.db"
    with pytest.raises(ValueError, match="required"):
        record_signal_review("", "new_host", "discovery", "expected_activity", db_path=database)
    with pytest.raises(ValueError, match="Disposition"):
        record_signal_review("host", "new_host", "discovery", "ignore", db_path=database)
    with pytest.raises(ValueError, match="2000 characters"):
        record_signal_review(
            "host", "new_host", "discovery", "expected_activity", "x" * 2001, database
        )


def test_empty_history_and_bounded_limit(tmp_path):
    database = tmp_path / "nexus.db"
    assert get_signal_review_history(db_path=database)["reviews"] == []
    for index in range(3):
        record_signal_review(
            f"192.0.2.{index + 1}", "new_host", "discovery",
            "needs_investigation", db_path=database,
        )
    assert get_signal_review_history(limit=2, db_path=database)["count"] == 2


def test_database_rejects_review_updates_and_deletes(tmp_path):
    import sqlite3

    database = tmp_path / "nexus.db"
    review = record_signal_review(
        "192.0.2.10", "new_host", "discovery", "expected_activity", db_path=database
    )

    with sqlite3.connect(database) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE anomaly_signal_reviews SET disposition = ? WHERE id = ?",
                ("false_positive", review["id"]),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM anomaly_signal_reviews WHERE id = ?", (review["id"],)
            )

    history = get_signal_review_history(db_path=database)
    assert history["count"] == 1
    assert history["reviews"][0]["disposition"] == "expected_activity"
