"""Tests for append-only cross-layer recommendation verification."""

import sqlite3

import pytest

from app.services.cross_layer_cases import create_cross_layer_case
from app.services.cross_layer_recommendation_reviews import (
    get_cross_layer_recommendation_reviews,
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


def _case(db):
    return create_cross_layer_case("Synthetic cross-layer case", _snapshot(), db_path=db)


def test_review_records_outcome_and_after_check_evidence(tmp_path):
    db = tmp_path / "nexus.db"
    case = _case(db)
    result = record_cross_layer_recommendation_review(
        case["id"],
        "cross-layer-review-1",
        "issue_still_present",
        "Synthetic resolver check still fails.",
        [{"source": "synthetic-check", "observation": "timeout"}],
        db_path=db,
    )
    history = get_cross_layer_recommendation_reviews(case["id"], db_path=db)
    assert result["outcome"] == "issue_still_present"
    assert history["count"] == 1
    assert history["reviews"][0]["evidence_after"][0]["observation"] == "timeout"


def test_review_rejects_unknown_recommendation_and_invalid_outcome(tmp_path):
    db = tmp_path / "nexus.db"
    case = _case(db)
    with pytest.raises(ValueError, match="does not belong"):
        record_cross_layer_recommendation_review(
            case["id"], "unknown", "no_issue_found", db_path=db
        )
    with pytest.raises(ValueError, match="outcome"):
        record_cross_layer_recommendation_review(
            case["id"], "cross-layer-review-1", "maybe", db_path=db
        )


def test_review_validates_bounds_and_missing_case(tmp_path):
    db = tmp_path / "nexus.db"
    case = _case(db)
    with pytest.raises(ValueError, match="2000"):
        record_cross_layer_recommendation_review(
            case["id"], "cross-layer-review-1", "inconclusive", "x" * 2001, db_path=db
        )
    with pytest.raises(ValueError, match="50"):
        record_cross_layer_recommendation_review(
            case["id"], "cross-layer-review-1", "inconclusive",
            evidence_after=[{}] * 51, db_path=db
        )
    with pytest.raises(LookupError):
        get_cross_layer_recommendation_reviews(999, db_path=db)


def test_review_history_rejects_updates_and_deletes(tmp_path):
    db = tmp_path / "nexus.db"
    case = _case(db)
    record_cross_layer_recommendation_review(
        case["id"], "cross-layer-review-1", "no_issue_found", db_path=db
    )
    with sqlite3.connect(db) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE cross_layer_recommendation_reviews SET notes = 'changed' WHERE case_id = ?",
                (case["id"],),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM cross_layer_recommendation_reviews WHERE case_id = ?",
                (case["id"],),
            )


def test_resolved_case_must_be_reopened_before_new_review(tmp_path):
    from app.services.cross_layer_cases import update_cross_layer_case_status

    db = tmp_path / "nexus.db"
    case = _case(db)
    update_cross_layer_case_status(case["id"], "resolved", db_path=db)
    with pytest.raises(ValueError, match="Reopen"):
        record_cross_layer_recommendation_review(
            case["id"], "cross-layer-review-1", "no_issue_found", db_path=db
        )
