"""Tests for consolidated cross-layer case reports."""

# ruff: noqa: I001
from app.services.cross_layer_cases import create_cross_layer_case, record_cross_layer_case_activity
from app.services.cross_layer_case_reports import build_cross_layer_case_report
from app.services.cross_layer_recommendation_reviews import (
    record_cross_layer_recommendation_review,
)


def _snapshot():
    return {
        "available": True,
        "evidence_count": 2,
        "correlation_count": 1,
        "correlations": [{
            "entity": "198.51.100.20",
            "severity": "warning",
            "sources": ["dns_answer", "health_alert"],
            "evidence_count": 2,
        }],
        "source_counts": {"dns_answer": 1, "health_alert": 1},
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }


def test_report_combines_evidence_recommendations_reviews_and_timeline(tmp_path):
    db = tmp_path / "nexus.db"
    case = create_cross_layer_case("Synthetic report case", _snapshot(), db_path=db)
    record_cross_layer_case_activity(
        case["id"], "Analyst reviewed synthetic evidence.", db_path=db
    )
    record_cross_layer_recommendation_review(
        case["id"],
        "cross-layer-review-1",
        "issue_resolved",
        "Synthetic after-check indicates recovery.",
        [{"source": "synthetic-check", "observation": "reachable"}],
        db_path=db,
    )

    report = build_cross_layer_case_report(case["id"], db_path=db)

    assert report["available"] is True
    assert report["case"]["id"] == case["id"]
    assert report["evidence_snapshot"]["evidence_count"] == 2
    assert report["recommendation_summary"]["total"] >= 1
    assert report["recommendation_summary"]["verified_complete"] == 1
    item = report["recommendation_summary"]["items"][0]
    assert item["latest_review"]["outcome"] == "issue_resolved"
    assert item["latest_review"]["evidence_after"][0]["observation"] == "reachable"
    assert report["review_summary"]["outcome_counts"]["issue_resolved"] == 1
    assert len(report["activity_timeline"]) == 3
    assert report["root_cause_confirmed"] is False
    assert report["attack_confirmed"] is False


def test_latest_review_controls_verification_status(tmp_path):
    db = tmp_path / "nexus.db"
    case = create_cross_layer_case("Synthetic report case", _snapshot(), db_path=db)
    record_cross_layer_recommendation_review(
        case["id"], "cross-layer-review-1", "no_issue_found", db_path=db
    )
    record_cross_layer_recommendation_review(
        case["id"], "cross-layer-review-1", "inconclusive", db_path=db
    )

    report = build_cross_layer_case_report(case["id"], db_path=db)

    item = report["recommendation_summary"]["items"][0]
    assert item["review_count"] == 2
    assert item["verification_status"] == "pending_or_inconclusive"
    assert report["recommendation_summary"]["verified_complete"] == 0


def test_report_for_missing_case_raises_lookup_error(tmp_path):
    import pytest

    with pytest.raises(LookupError):
        build_cross_layer_case_report(999, db_path=tmp_path / "missing.db")
