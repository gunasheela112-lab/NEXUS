"""Tests for cross-layer recommendation outcome intelligence."""

import json

import pytest

from app.services.cross_layer_case_trends import analyse_cross_layer_case_trends
from app.services.cross_layer_case_outcomes import analyse_cross_layer_recommendation_outcomes
from app.services.cross_layer_cases import create_cross_layer_case
from app.services.cross_layer_recommendation_reviews import (
    record_cross_layer_recommendation_review,
)
from app.services.cross_layer_recommendations import build_cross_layer_recommendations


def _snapshot(entity="198.51.100.20"):
    snapshot = {
        "available": True,
        "evidence_count": 2,
        "source_counts": {"dns_answer": 1, "health_alert": 1},
        "correlation_count": 1,
        "correlations": [{
            "entity": entity,
            "sources": ["dns_answer", "health_alert"],
            "evidence_count": 2,
            "evidence": [
                {"source": "dns_answer", "signal": "dns_answer_observed"},
                {"source": "health_alert", "signal": "latency_alert"},
            ],
        }],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
    return snapshot


def _create_case(db, title, snapshot=None):
    return create_cross_layer_case(
        title,
        snapshot or _snapshot(),
        db_path=db,
    )


def test_empty_history_is_unavailable(tmp_path):
    result = analyse_cross_layer_recommendation_outcomes(db_path=tmp_path / "missing.db")
    assert result["available"] is False
    assert result["categories"] == []


def test_pending_and_reviewed_recommendations_are_counted(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    recommendations = build_cross_layer_recommendations(snapshot)["recommendations"]
    _create_case(db, "Synthetic outcome case", snapshot)
    recommendation_id = recommendations[0]["id"]
    record_cross_layer_recommendation_review(
        1, recommendation_id, "issue_still_present", db_path=db
    )

    result = analyse_cross_layer_recommendation_outcomes(db_path=db)

    assert result["recommendation_count"] == len(recommendations)
    assert result["reviewed_recommendation_count"] == 1
    assert result["pending_review_count"] == len(recommendations) - 1
    assert result["latest_outcome_counts"] == {"issue_still_present": 1}


def test_latest_outcome_and_all_attempts_are_reported_separately(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    _create_case(db, "Synthetic review history", snapshot)
    recommendation_id = build_cross_layer_recommendations(snapshot)["recommendations"][0]["id"]
    record_cross_layer_recommendation_review(
        1, recommendation_id, "issue_still_present", db_path=db
    )
    record_cross_layer_recommendation_review(
        1, recommendation_id, "inconclusive", db_path=db
    )

    result = analyse_cross_layer_recommendation_outcomes(db_path=db)

    assert result["latest_outcome_counts"] == {"inconclusive": 1}
    assert result["review_attempt_outcome_counts"] == {
        "inconclusive": 1,
        "issue_still_present": 1,
    }
    assert result["categories"][0]["review_attempt_outcome_counts"] == {
        "inconclusive": 1,
        "issue_still_present": 1,
    }


def test_category_summary_omits_entities_and_case_titles(tmp_path):
    db = tmp_path / "nexus.db"
    _create_case(db, "Synthetic first case", _snapshot("198.51.100.20"))
    _create_case(db, "Synthetic second case", _snapshot("203.0.113.40"))

    result = analyse_cross_layer_recommendation_outcomes(db_path=db)
    rendered = json.dumps(result)

    assert result["categories"][0]["case_count"] == 2
    assert "198.51.100.20" not in rendered
    assert "203.0.113.40" not in rendered
    assert "Synthetic first case" not in rendered


def test_repeated_review_attempts_are_not_counted_as_multiple_reviewed_items(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    _create_case(db, "Synthetic repeated review", snapshot)
    recommendation_id = build_cross_layer_recommendations(snapshot)["recommendations"][0]["id"]
    record_cross_layer_recommendation_review(
        1, recommendation_id, "no_issue_found", db_path=db
    )
    record_cross_layer_recommendation_review(
        1, recommendation_id, "inconclusive", db_path=db
    )

    result = analyse_cross_layer_recommendation_outcomes(db_path=db)

    assert result["reviewed_recommendation_count"] == 1
    assert result["review_attempt_outcome_counts"]["no_issue_found"] == 1
    assert result["review_attempt_outcome_counts"]["inconclusive"] == 1


def test_limit_validation(tmp_path):
    with pytest.raises(ValueError, match="limit"):
        analyse_cross_layer_recommendation_outcomes(limit=0, db_path=tmp_path / "nexus.db")
    with pytest.raises(ValueError, match="limit"):
        analyse_cross_layer_recommendation_outcomes(limit=101, db_path=tmp_path / "nexus.db")
