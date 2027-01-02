"""Tests for recurring DNS investigation case trends."""

import json
import sqlite3

import pytest

from app.services.dns_case_trends import analyse_dns_case_trends
from app.services.dns_intelligence import record_dns_query_events
from app.services.dns_investigation_cases import (
    create_dns_investigation_case,
    list_dns_investigation_cases,
    record_dns_recommendation_review,
)


def _seed_dns(path):
    events = []
    for minute in range(6):
        events.append({
            "query_name": "alpha.example.test",
            "query_type": "A",
            "response_code": "SERVFAIL" if minute >= 3 else "NOERROR",
            "resolver_ip": "192.0.2.53",
            "response_ips": [],
            "queried_at": f"2027-01-01T00:{minute:02d}:00Z",
            "source": "synthetic_test",
        })
    record_dns_query_events(events, path)


def test_dns_case_trends_detect_repeated_labels_without_raw_identifiers(tmp_path):
    db = tmp_path / "nexus.db"
    _seed_dns(db)
    first = create_dns_investigation_case("Synthetic DNS case one", db_path=db)
    second = create_dns_investigation_case("Synthetic DNS case two", db_path=db)

    for case in (first, second):
        saved = next(
            item for item in list_dns_investigation_cases(db)["cases"]
            if item["id"] == case["id"]
        )
        evidence = saved["evidence"]
        evidence["components"]["failure_diagnosis"]["diagnosis"] = (
            "likely_resolver_specific"
        )
        evidence["components"]["failure_diagnosis"]["findings"] = [{
            "type": "resolver_specific_failure_pattern",
            "resolver_ip": "192.0.2.53",
            "domains_with_alternate_resolver_success": ["alpha.example.test"],
        }]
        evidence["components"]["resolver_reliability"]["findings"] = [{
            "signal": "dns_resolver_error_rate_increased",
            "resolver_ip": "192.0.2.53",
        }]
        with sqlite3.connect(db) as connection:
            connection.execute(
                "UPDATE dns_investigation_cases SET evidence_json = ? WHERE id = ?",
                (json.dumps(evidence), case["id"]),
            )

    recommendation_id = next(
        item for item in list_dns_investigation_cases(db)["cases"]
        if item["id"] == first["id"]
    )["recommendations"]["recommendations"][0]["id"]
    record_dns_recommendation_review(
        first["id"], recommendation_id, "issue_still_present", db_path=db
    )

    result = analyse_dns_case_trends(db_path=db)
    assert result["available"] is True
    assert result["cases_analysed"] == 2
    assert result["recurring_pattern_count"] >= 2
    assert any(
        item["pattern"] == "resolver_specific_failure_pattern"
        and item["case_count"] == 2
        for item in result["recurring_patterns"]
    )
    assert result["review_outcome_counts"] == {"issue_still_present": 1}
    rendered = json.dumps(result)
    assert "192.0.2.53" not in rendered
    assert "alpha.example.test" not in rendered
    assert result["root_cause_confirmed"] is False
    assert result["attack_confirmed"] is False


def test_dns_case_trends_require_two_cases_for_recurrence(tmp_path):
    db = tmp_path / "nexus.db"
    _seed_dns(db)
    create_dns_investigation_case("One synthetic DNS case", db_path=db)

    result = analyse_dns_case_trends(db_path=db)
    assert result["cases_analysed"] == 1
    assert result["recurring_patterns"] == []
    assert result["recommendation_category_trends"] == []


def test_dns_case_trends_handle_empty_history_and_validate_limit(tmp_path):
    db = tmp_path / "empty.db"
    result = analyse_dns_case_trends(db_path=db)
    assert result["available"] is False
    assert result["cases_analysed"] == 0

    with pytest.raises(ValueError, match="limit must be"):
        analyse_dns_case_trends(limit=0, db_path=db)
