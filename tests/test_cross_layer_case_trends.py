"""Tests for recurring cross-layer investigation case intelligence."""

import json

import pytest

from app.services.cross_layer_case_trends import analyse_cross_layer_case_trends
from app.services.cross_layer_cases import create_cross_layer_case
from app.services.cross_layer_recommendation_reviews import (
    record_cross_layer_recommendation_review,
)
from app.services.cross_layer_recommendations import build_cross_layer_recommendations


def _snapshot(entity="198.51.100.20", source="dns_answer"):
    snapshot = {
        "available": True,
        "evidence_count": 3,
        "source_counts": {source: 2, "health_alert": 1},
        "correlation_count": 1,
        "correlations": [{
            "entity": entity,
            "sources": [source, "health_alert"],
            "evidence": [
                {"source": source, "signal": "dns_answer_observed"},
                {"source": "health_alert", "signal": "latency_alert"},
            ],
        }],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
    return snapshot


def _case(db, title, snapshot=None):
    return create_cross_layer_case(
        title,
        snapshot or _snapshot(),
        db_path=db,
    )


def test_empty_history_is_unavailable(tmp_path):
    result = analyse_cross_layer_case_trends(db_path=tmp_path / "missing.db")
    assert result["available"] is False
    assert result["recurring_patterns"] == []


def test_recurring_patterns_require_two_distinct_cases(tmp_path):
    db = tmp_path / "nexus.db"
    _case(db, "Synthetic first case")
    result = analyse_cross_layer_case_trends(db_path=db)
    assert result["recurring_pattern_count"] == 0

    _case(db, "Synthetic second case")
    result = analyse_cross_layer_case_trends(db_path=db)
    assert result["recurring_pattern_count"] == 1
    assert result["recurring_patterns"][0]["case_count"] == 2
    assert result["recurring_signal_count"] == 2


def test_pattern_counts_are_case_based_and_entities_are_omitted(tmp_path):
    db = tmp_path / "nexus.db"
    _case(db, "Synthetic case one", _snapshot("198.51.100.20"))
    _case(db, "Synthetic case two", _snapshot("203.0.113.44"))
    result = analyse_cross_layer_case_trends(db_path=db)

    assert result["recurring_patterns"][0]["case_count"] == 2
    rendered = json.dumps(result)
    assert "198.51.100.20" not in rendered
    assert "203.0.113.44" not in rendered
    assert "Synthetic case one" not in rendered


def test_review_outcomes_are_aggregated_descriptively(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    snapshot["recommendations"] = build_cross_layer_recommendations(snapshot)
    case = _case(db, "Synthetic review case", snapshot)
    recommendation_id = snapshot["recommendations"]["recommendations"][0]["id"]
    record_cross_layer_recommendation_review(
        case["id"], recommendation_id, "inconclusive", db_path=db
    )
    result = analyse_cross_layer_case_trends(db_path=db)
    assert result["analyst_review_outcome_counts"] == {"inconclusive": 1}


def test_limit_validation(tmp_path):
    with pytest.raises(ValueError, match="limit"):
        analyse_cross_layer_case_trends(limit=0, db_path=tmp_path / "nexus.db")
    with pytest.raises(ValueError, match="limit"):
        analyse_cross_layer_case_trends(limit=101, db_path=tmp_path / "nexus.db")


def test_only_matching_source_signal_patterns_are_recurring(tmp_path):
    db = tmp_path / "nexus.db"
    _case(db, "Synthetic DNS case", _snapshot(source="dns_answer"))
    _case(db, "Synthetic discovery case", _snapshot(source="lan_discovery"))
    result = analyse_cross_layer_case_trends(db_path=db)
    assert result["recurring_pattern_count"] == 0
    assert result["recurring_signal_count"] == 1
