"""Tests for review-aware anomaly signal context."""

from app.services.signal_review_intelligence import build_review_aware_signal_report
from app.services.signal_reviews import record_signal_review


def test_attaches_latest_exact_review_without_hiding_signal(tmp_path):
    database = tmp_path / "nexus.db"
    record_signal_review(
        "192.0.2.10", "new_host", "discovery", "false_positive",
        "Approved test host.", db_path=database,
    )
    record_signal_review(
        "192.0.2.10", "new_host", "discovery", "expected_activity",
        "Confirmed in asset register.", db_path=database,
    )
    signals = [
        {
            "entity": "192.0.2.10",
            "category": "new_host",
            "source": "discovery",
            "severity": "informational",
        },
        {
            "entity": "192.0.2.11",
            "category": "new_host",
            "source": "discovery",
            "severity": "informational",
        },
    ]

    report = build_review_aware_signal_report(signals, str(database))

    assert report["count"] == 2
    assert report["reviewed_signal_count"] == 1
    assert report["unreviewed_signal_count"] == 1
    assert report["signals"][0]["analyst_review"]["disposition"] == "expected_activity"
    assert report["signals"][0]["severity"] == "informational"
    assert report["signals"][1]["analyst_review"] is None


def test_review_for_different_source_does_not_match(tmp_path):
    database = tmp_path / "nexus.db"
    record_signal_review(
        "192.0.2.10", "new_host", "inventory", "needs_investigation",
        db_path=database,
    )
    result = build_review_aware_signal_report(
        [{"entity": "192.0.2.10", "category": "new_host", "source": "discovery"}],
        str(database),
    )

    assert result["reviewed_signal_count"] == 0
    assert result["signals"][0]["analyst_review"] is None


def test_empty_report_is_safe(tmp_path):
    result = build_review_aware_signal_report([], str(tmp_path / "empty.db"))

    assert result["count"] == 0
    assert result["signals"] == []
