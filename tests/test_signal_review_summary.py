"""Tests for descriptive analyst review summaries."""

from app.services.signal_review_summary import build_signal_review_summary
from app.services.signal_reviews import record_signal_review


def test_summary_counts_dispositions_and_categories(tmp_path):
    database = tmp_path / "nexus.db"
    record_signal_review(
        "192.0.2.10", "new_host", "discovery", "expected_activity", db_path=database
    )
    record_signal_review(
        "192.0.2.10", "new_host", "discovery", "needs_investigation", db_path=database
    )
    record_signal_review(
        "192.0.2.20", "port_change", "discovery", "false_positive", db_path=database
    )

    summary = build_signal_review_summary(db_path=str(database))

    assert summary["review_count"] == 3
    assert summary["unique_signal_count"] == 2
    assert summary["disposition_counts"] == {
        "expected_activity": 1,
        "false_positive": 1,
        "needs_investigation": 1,
    }
    assert summary["category_summary"][0]["category"] == "new_host"
    assert summary["category_summary"][0]["review_count"] == 2


def test_summary_handles_empty_history(tmp_path):
    summary = build_signal_review_summary(db_path=str(tmp_path / "empty.db"))

    assert summary["review_count"] == 0
    assert summary["unique_signal_count"] == 0
    assert summary["disposition_counts"] == {}
    assert summary["most_recent_review"] is None
