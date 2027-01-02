"""Tests for the unified, read-only investigation assistant."""

from app.services import investigation_assistant


def test_assistant_combines_hypotheses_diagnostics_cases_and_history(monkeypatch):
    monkeypatch.setattr(
        investigation_assistant,
        "analyse_root_causes",
        lambda **kwargs: {
            "hypothesis_count": 1,
            "hypotheses": [{
                "hypothesis_id": "shared_connectivity_path",
                "title": "Possible shared path issue",
                "confidence": "moderate",
                "supporting_evidence": ["Two targets failed repeatedly."],
                "recommended_checks": ["Check the approved gateway monitoring."],
            }],
        },
    )
    monkeypatch.setattr(
        investigation_assistant,
        "build_diagnostic_recommendations",
        lambda **kwargs: {
            "count": 1,
            "recommendations": [{
                "diagnostic_key": "connectivity_loss:target-a",
                "priority": "critical",
                "title": "Investigate connectivity loss",
                "purpose": "Locate the failure.",
                "evidence": [{"source": "health_alert"}],
                "steps": ["Check interface status."],
                "safety": "Read-only.",
            }],
        },
    )
    monkeypatch.setattr(
        investigation_assistant,
        "build_incident_intelligence",
        lambda **kwargs: {"available": True, "generated_at": "2027-01-01T00:00:00+00:00",
                          "count": 2},
    )
    monkeypatch.setattr(
        investigation_assistant,
        "list_investigation_cases",
        lambda **kwargs: {"cases": [
            {"id": 7, "title": "Gateway review", "status": "open",
             "created_at": "2027-01-01T00:00:00+00:00",
             "updated_at": "2027-01-01T00:00:00+00:00"},
            {"id": 8, "title": "Closed review", "status": "resolved"},
        ]},
    )
    monkeypatch.setattr(
        investigation_assistant,
        "get_diagnostic_history",
        lambda **kwargs: {"count": 1, "records": [{"id": 3, "outcome": "inconclusive"}]},
    )

    result = investigation_assistant.build_investigation_assistant()

    assert result["available"] is True
    assert result["summary"]["open_cases"] == 1
    assert result["summary"]["timeline_events"] == 2
    assert result["actions"][0]["priority"] == "critical"
    assert result["actions"][1]["hypothesis_id"] == "shared_connectivity_path"
    assert result["root_cause_confirmed"] is False
    assert result["execution_mode"] == "analyst_guided_read_only"


def test_assistant_deduplicates_identical_root_cause_checks(monkeypatch):
    monkeypatch.setattr(
        investigation_assistant,
        "analyse_root_causes",
        lambda **kwargs: {"hypothesis_count": 2, "hypotheses": [
            {"hypothesis_id": "a", "title": "A", "confidence": "low",
             "supporting_evidence": ["e1"], "recommended_checks": ["Check gateway."]},
            {"hypothesis_id": "b", "title": "B", "confidence": "low",
             "supporting_evidence": ["e2"], "recommended_checks": ["Check gateway."]},
        ]},
    )
    monkeypatch.setattr(
        investigation_assistant, "build_diagnostic_recommendations",
        lambda **kwargs: {"count": 0, "recommendations": []},
    )
    monkeypatch.setattr(
        investigation_assistant, "build_incident_intelligence",
        lambda **kwargs: {"available": False, "generated_at": None, "count": 0},
    )
    monkeypatch.setattr(
        investigation_assistant, "list_investigation_cases",
        lambda **kwargs: {"cases": []},
    )
    monkeypatch.setattr(
        investigation_assistant, "get_diagnostic_history",
        lambda **kwargs: {"count": 0, "records": []},
    )

    result = investigation_assistant.build_investigation_assistant()

    assert len(result["actions"]) == 1
    assert result["actions"][0]["instruction"] == "Check gateway."


def test_assistant_empty_sources_returns_unavailable(monkeypatch):
    monkeypatch.setattr(
        investigation_assistant, "analyse_root_causes",
        lambda **kwargs: {"hypothesis_count": 0, "hypotheses": []},
    )
    monkeypatch.setattr(
        investigation_assistant, "build_diagnostic_recommendations",
        lambda **kwargs: {"count": 0, "recommendations": []},
    )
    monkeypatch.setattr(
        investigation_assistant, "build_incident_intelligence",
        lambda **kwargs: {"available": False, "generated_at": None, "count": 0},
    )
    monkeypatch.setattr(
        investigation_assistant, "list_investigation_cases",
        lambda **kwargs: {"cases": []},
    )
    monkeypatch.setattr(
        investigation_assistant, "get_diagnostic_history",
        lambda **kwargs: {"count": 0, "records": []},
    )

    result = investigation_assistant.build_investigation_assistant()

    assert result["available"] is False
    assert result["actions"] == []
    assert result["open_cases"] == []
