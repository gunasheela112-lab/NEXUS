"""Tests for persistent DNS investigation cases."""

import sqlite3

import pytest

from app.services.dns_intelligence import record_dns_query_events
from app.services.dns_investigation_cases import (
    build_dns_investigation_case_report,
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


def test_dns_case_requires_verified_recommendations_before_resolution(tmp_path):
    db = tmp_path / "nexus.db"
    _seed_dns(db)
    case = create_dns_investigation_case("DNS resolution review", db_path=db)
    saved = list_dns_investigation_cases(db)["cases"][0]
    recommendation_ids = [
        item["id"] for item in saved["recommendations"]["recommendations"]
    ]

    with pytest.raises(ValueError, match="every recommendation"):
        update_dns_investigation_case_status(case["id"], "resolved", db)

    from app.services.dns_investigation_cases import record_dns_recommendation_review

    for recommendation_id in recommendation_ids:
        record_dns_recommendation_review(
            case["id"],
            recommendation_id,
            "no_issue_found",
            "Completed the authorised checks; no fault reproduced.",
            [{"source": "synthetic_test", "result": "no_issue_found"}],
            db,
        )

    resolved = update_dns_investigation_case_status(case["id"], "resolved", db)
    assert resolved["status"] == "resolved"


def test_dns_recommendation_review_validates_case_and_recommendation(tmp_path):
    from app.services.dns_investigation_cases import record_dns_recommendation_review

    db = tmp_path / "nexus.db"
    _seed_dns(db)
    case = create_dns_investigation_case("DNS review", db_path=db)
    recommendation_id = list_dns_investigation_cases(db)["cases"][0]["recommendations"][
        "recommendations"
    ][0]["id"]
    with pytest.raises(ValueError, match="does not belong"):
        record_dns_recommendation_review(
            case["id"], "unknown-review", "no_issue_found", db_path=db
        )
    with pytest.raises(ValueError, match="Unsupported"):
        record_dns_recommendation_review(
            case["id"], recommendation_id, "skip", db_path=db
        )


def test_dns_recommendation_reviews_are_append_only(tmp_path):
    from app.services.dns_investigation_cases import (
        get_dns_recommendation_reviews,
        record_dns_recommendation_review,
    )

    db = tmp_path / "nexus.db"
    _seed_dns(db)
    case = create_dns_investigation_case("DNS review", db_path=db)
    recommendation_id = list_dns_investigation_cases(db)["cases"][0]["recommendations"][
        "recommendations"
    ][0]["id"]
    record_dns_recommendation_review(
        case["id"], recommendation_id, "issue_still_present", "Still failing.", db_path=db
    )
    history = get_dns_recommendation_reviews(case["id"], db)
    assert history["count"] == 1
    assert history["reviews"][0]["outcome"] == "issue_still_present"

    with sqlite3.connect(db) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE dns_case_recommendation_reviews SET notes = 'changed' WHERE case_id = ?",
                (case["id"],),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM dns_case_recommendation_reviews WHERE case_id = ?",
                (case["id"],),
            )


def test_resolved_dns_case_must_be_reopened_before_more_reviews(tmp_path):
    from app.services.dns_investigation_cases import record_dns_recommendation_review

    db = tmp_path / "nexus.db"
    _seed_dns(db)
    case = create_dns_investigation_case("DNS review", db_path=db)
    recommendation_id = list_dns_investigation_cases(db)["cases"][0]["recommendations"][
        "recommendations"
    ][0]["id"]
    record_dns_recommendation_review(
        case["id"], recommendation_id, "no_issue_found", db_path=db
    )
    update_dns_investigation_case_status(case["id"], "resolved", db)
    with pytest.raises(ValueError, match="Reopen"):
        record_dns_recommendation_review(
            case["id"], recommendation_id, "issue_still_present", db_path=db
        )


def test_dns_case_report_combines_snapshot_reviews_and_activity(tmp_path):
    db = tmp_path / "nexus.db"
    _seed_dns(db)
    case = create_dns_investigation_case("DNS report test", db_path=db)
    saved = list_dns_investigation_cases(db)["cases"][0]
    recommendation_id = saved["recommendations"]["recommendations"][0]["id"]

    from app.services.dns_investigation_cases import record_dns_recommendation_review

    record_dns_recommendation_review(
        case["id"],
        recommendation_id,
        "issue_still_present",
        "Synthetic check indicates the issue remains.",
        [{"source": "synthetic_test", "result": "still_present"}],
        db,
    )
    record_dns_case_activity(case["id"], "Analyst compared the sample logs.", db)

    report = build_dns_investigation_case_report(case["id"], db)
    assert report["available"] is True
    assert report["report_type"] == "dns_investigation_case"
    assert report["case"]["id"] == case["id"]
    assert report["evidence_snapshot"]["events_analysed"] == 6
    assert report["recommendation_summary"]["total"] >= 1
    assert report["recommendation_summary"]["pending_or_inconclusive"] >= 1
    assert report["review_summary"]["outcome_counts"]["issue_still_present"] == 1
    assert report["activity_timeline"][-1]["detail"] == (
        "Analyst compared the sample logs."
    )
    assert any("does not independently verify" in item for item in report["limitations"])


def test_dns_case_report_rejects_missing_case(tmp_path):
    with pytest.raises(LookupError, match="not found"):
        build_dns_investigation_case_report(999, tmp_path / "missing.db")
