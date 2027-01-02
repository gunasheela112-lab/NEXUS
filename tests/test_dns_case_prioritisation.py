"""Tests for evidence-explained DNS case prioritisation."""

import json
import sqlite3

import pytest

from app.services.dns_case_prioritisation import prioritise_dns_investigation_cases
from app.services.dns_intelligence import record_dns_query_events
from app.services.dns_investigation_cases import (
    create_dns_investigation_case,
    list_dns_investigation_cases,
    record_dns_recommendation_review,
)


def _seed_dns(path):
    events = []
    for minute in range(8):
        events.append({
            "query_name": "sample.example.test",
            "query_type": "A",
            "response_code": "SERVFAIL" if minute >= 4 else "NOERROR",
            "resolver_ip": "192.0.2.53",
            "response_ips": [],
            "queried_at": f"2027-01-01T00:{minute:02d}:00Z",
            "source": "synthetic_test",
        })
    record_dns_query_events(events, path)


def test_prioritisation_ranks_open_cases_with_unresolved_reviews_higher(tmp_path):
    db = tmp_path / "nexus.db"
    _seed_dns(db)
    first = create_dns_investigation_case("Synthetic case one", db_path=db)
    second = create_dns_investigation_case("Synthetic case two", db_path=db)
    cases = list_dns_investigation_cases(db)["cases"]
    for case in cases:
        evidence = case["evidence"]
        evidence["corroborated_findings"] = [{"type": "synthetic_correlated_signal"}]
        evidence["components"]["failure_diagnosis"]["findings"] = [
            {"type": "resolver_specific_failure_pattern"}
        ]
        evidence["components"]["resolver_reliability"]["findings"] = [
            {"signal": "dns_resolver_error_rate_increased"}
        ]
        with sqlite3.connect(db) as connection:
            connection.execute(
                "UPDATE dns_investigation_cases SET evidence_json = ? WHERE id = ?",
                (json.dumps(evidence), case["id"]),
            )

    recommendation = cases[0]["recommendations"]["recommendations"][0]
    record_dns_recommendation_review(
        first["id"],
        recommendation["id"],
        "issue_still_present",
        db_path=db,
    )
    result = prioritise_dns_investigation_cases(db_path=db)
    ranked = result["prioritised_cases"]
    assert result["available"] is True
    assert {ranked[0]["case_id"], ranked[1]["case_id"]} == {first["id"], second["id"]}
    assert ranked[0]["case_id"] == first["id"]
    assert ranked[0]["priority_score"] > ranked[1]["priority_score"]
    assert ranked[0]["issue_still_present_count"] == 1
    assert ranked[0]["reasons"]
    assert result["root_cause_confirmed"] is False
    assert result["attack_confirmed"] is False
    rendered = json.dumps(result)
    assert "192.0.2.53" not in rendered
    assert "sample.example.test" not in rendered
    assert "Synthetic case" not in rendered


def test_prioritisation_handles_empty_history_and_validates_limit(tmp_path):
    db = tmp_path / "empty.db"
    result = prioritise_dns_investigation_cases(db_path=db)
    assert result["available"] is False
    assert result["prioritised_cases"] == []
    with pytest.raises(ValueError, match="limit must be"):
        prioritise_dns_investigation_cases(limit=101, db_path=db)
