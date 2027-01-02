"""Tests for transparent cross-layer case prioritisation."""

# ruff: noqa: I001
import json

import pytest

from app.services.cross_layer_case_prioritisation import prioritise_cross_layer_cases
from app.services.cross_layer_cases import create_cross_layer_case, update_cross_layer_case_status
from app.services.cross_layer_recommendation_reviews import (
    record_cross_layer_recommendation_review,
)
from app.services.cross_layer_recommendations import build_cross_layer_recommendations


def _snapshot(evidence_count=8):
    snapshot = {
        "available": True,
        "evidence_count": evidence_count,
        "source_counts": {"dns_answer": 4, "health_alert": 3, "lan_discovery": 1},
        "correlation_count": 1,
        "correlations": [{
            "entity": "198.51.100.20",
            "severity": "warning",
            "source_count": 2,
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
    snapshot["recommendations"] = build_cross_layer_recommendations(snapshot)
    return snapshot


def _case(db, title, snapshot=None):
    return create_cross_layer_case(title, snapshot or _snapshot(), db_path=db)


def test_empty_database_returns_unavailable(tmp_path):
    result = prioritise_cross_layer_cases(db_path=tmp_path / "missing.db")
    assert result["available"] is False
    assert result["prioritised_cases"] == []


def test_ranks_open_case_above_resolved_case_and_explains_score(tmp_path):
    db = tmp_path / "nexus.db"
    open_case = _case(db, "Synthetic open case", _snapshot(20))
    resolved_case = _case(db, "Synthetic resolved case", _snapshot(1))
    update_cross_layer_case_status(resolved_case["id"], "resolved", db_path=db)

    result = prioritise_cross_layer_cases(db_path=db)

    assert result["available"] is True
    assert result["prioritised_cases"][0]["case_id"] == open_case["id"]
    assert result["prioritised_cases"][0]["priority_score"] > (
        result["prioritised_cases"][1]["priority_score"]
    )
    assert "evidence_strength" in [
        factor["factor"] for factor in result["prioritised_cases"][0]["factors"]
    ]


def test_review_outcomes_change_pending_and_still_present_factors(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    case = _case(db, "Synthetic review case", snapshot)
    recommendation = snapshot["recommendations"]["recommendations"][0]
    record_cross_layer_recommendation_review(
        case["id"],
        recommendation["id"],
        "issue_still_present",
        db_path=db,
    )

    result = prioritise_cross_layer_cases(db_path=db)
    ranked = result["prioritised_cases"][0]

    assert ranked["pending_recommendation_count"] == 1
    assert ranked["issue_still_present_count"] == 1
    assert any(item["factor"] == "issue_still_present" for item in ranked["factors"])


def test_recurring_source_signal_pattern_is_detected_without_entity_output(tmp_path):
    db = tmp_path / "nexus.db"
    _case(db, "Synthetic first case")
    _case(db, "Synthetic second case")

    result = prioritise_cross_layer_cases(db_path=db)
    assert all(item["recurring_pattern_count"] >= 1 for item in result["prioritised_cases"])
    rendered = json.dumps(result)
    assert "198.51.100.20" not in rendered
    assert "Synthetic first case" not in rendered


def test_limit_validation(tmp_path):
    with pytest.raises(ValueError, match="limit"):
        prioritise_cross_layer_cases(limit=0, db_path=tmp_path / "nexus.db")
    with pytest.raises(ValueError, match="limit"):
        prioritise_cross_layer_cases(limit=101, db_path=tmp_path / "nexus.db")


def test_latest_review_outcome_controls_pending_count(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    case = _case(db, "Synthetic latest review case", snapshot)
    recommendation_id = snapshot["recommendations"]["recommendations"][0]["id"]
    record_cross_layer_recommendation_review(
        case["id"], recommendation_id, "no_issue_found", db_path=db
    )
    record_cross_layer_recommendation_review(
        case["id"], recommendation_id, "inconclusive", db_path=db
    )

    ranked = prioritise_cross_layer_cases(db_path=db)["prioritised_cases"][0]
    assert ranked["pending_recommendation_count"] == 1



def test_real_case_snapshot_without_embedded_recommendations_is_prioritised(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    snapshot.pop("recommendations")
    case = _case(db, "Synthetic raw evidence case", snapshot)

    ranked = prioritise_cross_layer_cases(db_path=db)["prioritised_cases"][0]

    assert ranked["case_id"] == case["id"]
    assert ranked["recommendation_count"] >= 1
    assert ranked["pending_recommendation_count"] == ranked["recommendation_count"]
