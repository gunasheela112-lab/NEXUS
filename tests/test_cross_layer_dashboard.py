"""Tests for the cross-layer dashboard summary."""

import pytest

from app.services import cross_layer_dashboard as dashboard


def _priorities():
    return {
        "available": True,
        "cases_analysed": 2,
        "prioritised_cases": [
            {
                "case_id": 12,
                "status": "open",
                "priority": "high",
                "priority_score": 51,
                "pending_recommendation_count": 2,
                "issue_still_present_count": 1,
                "reasons": ["synthetic"],
            },
            {
                "case_id": 11,
                "status": "acknowledged",
                "priority": "medium",
                "priority_score": 30,
                "pending_recommendation_count": 1,
                "issue_still_present_count": 0,
            },
        ],
    }


def _trends():
    return {
        "available": True,
        "workflow_status_counts": {"acknowledged": 1, "open": 1},
        "recurring_pattern_count": 1,
        "recurring_patterns": [
            {"pattern": ["dns_answer:dns_answer_observed"], "case_count": 2}
        ],
        "recurring_signal_count": 1,
        "recurring_signals": [
            {"signal": "dns_answer:dns_answer_observed", "case_count": 2}
        ],
    }


def _outcomes():
    return {
        "available": True,
        "recommendation_count": 3,
        "reviewed_recommendation_count": 1,
        "pending_review_count": 2,
        "latest_outcome_counts": {"issue_still_present": 1},
        "categories": [{"category": "cross_layer_evidence_review", "priority": "medium"}],
    }


def test_dashboard_combines_priority_trends_and_outcomes(monkeypatch):
    monkeypatch.setattr(dashboard, "prioritise_cross_layer_cases", lambda limit: _priorities())
    monkeypatch.setattr(dashboard, "analyse_cross_layer_case_trends", lambda limit: _trends())
    monkeypatch.setattr(
        dashboard, "analyse_cross_layer_recommendation_outcomes", lambda limit: _outcomes()
    )

    result = dashboard.build_cross_layer_dashboard_summary(limit=20)

    assert result["available"] is True
    assert result["window"]["case_limit"] == 20
    assert result["case_summary"]["priority_counts"] == {
        "critical": 0,
        "high": 1,
        "medium": 1,
        "low": 0,
    }
    assert result["case_summary"]["highest_priority_cases"][0]["case_id"] == 12
    assert result["recurrence_summary"]["recurring_pattern_count"] == 1
    assert result["recommendation_summary"]["pending_review_count"] == 2
    assert result["attack_confirmed"] is False


def test_dashboard_returns_unavailable_when_all_sources_are_empty(monkeypatch):
    empty = {"available": False}
    monkeypatch.setattr(dashboard, "prioritise_cross_layer_cases", lambda limit: empty)
    monkeypatch.setattr(dashboard, "analyse_cross_layer_case_trends", lambda limit: empty)
    monkeypatch.setattr(
        dashboard, "analyse_cross_layer_recommendation_outcomes", lambda limit: empty
    )

    result = dashboard.build_cross_layer_dashboard_summary()

    assert result["available"] is False
    assert result["case_summary"]["cases_analysed"] == 0
    assert result["recurrence_summary"]["top_patterns"] == []
    assert result["recommendation_summary"]["pending_review_count"] == 0


def test_dashboard_omits_sensitive_case_details(monkeypatch):
    priorities = _priorities()
    priorities["prioritised_cases"][0]["entity"] = "198.51.100.90"
    priorities["prioritised_cases"][0]["title"] = "Synthetic private case title"
    monkeypatch.setattr(dashboard, "prioritise_cross_layer_cases", lambda limit: priorities)
    monkeypatch.setattr(dashboard, "analyse_cross_layer_case_trends", lambda limit: _trends())
    monkeypatch.setattr(
        dashboard, "analyse_cross_layer_recommendation_outcomes", lambda limit: _outcomes()
    )

    result = dashboard.build_cross_layer_dashboard_summary()
    rendered = str(result)

    assert "198.51.100.90" not in rendered
    assert "Synthetic private case title" not in rendered
    assert "reasons" not in result["case_summary"]["highest_priority_cases"][0]


def test_dashboard_reports_partial_source_coverage(monkeypatch):
    monkeypatch.setattr(dashboard, "prioritise_cross_layer_cases", lambda limit: _priorities())
    monkeypatch.setattr(
        dashboard, "analyse_cross_layer_case_trends", lambda limit: {"available": False}
    )
    monkeypatch.setattr(
        dashboard, "analyse_cross_layer_recommendation_outcomes", lambda limit: _outcomes()
    )

    result = dashboard.build_cross_layer_dashboard_summary()

    assert result["available"] is True
    assert result["data_coverage"]["status"] == "partial"
    assert result["data_coverage"]["available_section_count"] == 2
    assert result["data_coverage"]["sections"] == {
        "case_priorities": True,
        "recurring_patterns": False,
        "recommendation_outcomes": True,
    }


def test_dashboard_reports_unavailable_source_coverage(monkeypatch):
    empty = {"available": False}
    monkeypatch.setattr(dashboard, "prioritise_cross_layer_cases", lambda limit: empty)
    monkeypatch.setattr(dashboard, "analyse_cross_layer_case_trends", lambda limit: empty)
    monkeypatch.setattr(
        dashboard, "analyse_cross_layer_recommendation_outcomes", lambda limit: empty
    )

    result = dashboard.build_cross_layer_dashboard_summary()

    assert result["data_coverage"]["status"] == "unavailable"
    assert result["data_coverage"]["available_section_count"] == 0


def test_dashboard_validates_limit():
    with pytest.raises(ValueError, match="limit"):
        dashboard.build_cross_layer_dashboard_summary(limit=0)
    with pytest.raises(ValueError, match="limit"):
        dashboard.build_cross_layer_dashboard_summary(limit=101)
