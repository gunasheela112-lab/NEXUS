"""Tests for cross-layer evidence coverage and source agreement."""

import json

import pytest

from app.services.cross_layer_case_evidence_quality import (
    assess_cross_layer_evidence_quality,
)
from app.services.cross_layer_cases import create_cross_layer_case


def _snapshot(entity="198.51.100.8", sources=None):
    sources = sources or ["dns_answer", "lan_discovery"]
    return {
        "available": True,
        "evidence_count": len(sources),
        "source_counts": {source: 1 for source in sources},
        "correlation_count": 1,
        "correlations": [{
            "entity": entity,
            "sources": sources,
            "evidence": [{"source": source, "signal": "synthetic_signal"} for source in sources],
        }],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }


def _save(db, title, snapshot):
    return create_cross_layer_case(title, snapshot, db_path=db)


def test_empty_history_is_unavailable(tmp_path):
    result = assess_cross_layer_evidence_quality(db_path=tmp_path / "missing.db")
    assert result["available"] is False
    assert result["case_assessments"] == []


def test_coverage_bands_and_multi_source_agreement(tmp_path):
    db = tmp_path / "nexus.db"
    _save(db, "Synthetic broad case", _snapshot(sources=[
        "dns_answer", "lan_discovery", "service_exposure", "health_alert"
    ]))
    _save(db, "Synthetic limited case", _snapshot(
        entity="203.0.113.9", sources=["dns_answer"]
    ))

    result = assess_cross_layer_evidence_quality(db_path=db)
    by_id = {item["case_id"]: item for item in result["case_assessments"]}

    assert result["summary"]["coverage_band_case_counts"] == {
        "limited": 1, "moderate": 0, "broad": 1
    }
    broad = next(item for item in by_id.values() if item["coverage_band"] == "broad")
    assert broad["source_agreement"] == "observed"
    assert broad["multi_source_correlation_count"] == 1
    assert result["summary"]["cases_with_multi_source_agreement"] == 1


def test_unavailable_conflict_assessment_omits_sensitive_details(tmp_path):
    db = tmp_path / "nexus.db"
    _save(db, "Synthetic private case", _snapshot())
    result = assess_cross_layer_evidence_quality(db_path=db)

    rendered = json.dumps(result)
    assert "198.51.100.8" not in rendered
    assert "Synthetic private case" not in rendered
    assert result["case_assessments"][0]["conflicting_observations"]["status"] == (
        "not_observed_or_not_assessable"
    )
    assert result["attack_confirmed"] is False


def test_single_source_is_not_multi_source_agreement(tmp_path):
    db = tmp_path / "nexus.db"
    _save(db, "Synthetic single source", _snapshot(sources=["dns_answer"]))
    result = assess_cross_layer_evidence_quality(db_path=db)
    assert result["case_assessments"][0]["source_agreement"] == "not_observed"


def test_limit_validation(tmp_path):
    with pytest.raises(ValueError, match="limit"):
        assess_cross_layer_evidence_quality(limit=0, db_path=tmp_path / "nexus.db")
    with pytest.raises(ValueError, match="limit"):
        assess_cross_layer_evidence_quality(limit=101, db_path=tmp_path / "nexus.db")


def test_explicit_cross_source_conflict_is_flagged_without_values(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    snapshot["correlations"][0]["evidence"] = [
        {
            "source": "dns_answer",
            "signal": "dns_answer_observed",
            "observation_key": "resolver_health",
            "observation_value": "healthy",
            "timestamp": "2027-01-02T10:00:00+00:00",
        },
        {
            "source": "health_alert",
            "signal": "resolver_health_alert",
            "observation_key": "resolver_health",
            "observation_value": "unhealthy",
            "timestamp": "2027-01-02T10:05:00+00:00",
        },
    ]
    _save(db, "Synthetic conflict case", snapshot)

    result = assess_cross_layer_evidence_quality(db_path=db)
    assessment = result["case_assessments"][0]
    conflict = assessment["conflicting_observations"]["items"][0]

    assert assessment["conflicting_observations"]["status"] == (
        "potential_conflict_needs_review"
    )
    assert conflict["source_categories"] == ["dns_answer", "health_alert"]
    assert conflict["time_window_seconds"] == 300
    rendered = json.dumps(result)
    assert "healthy" not in rendered
    assert "unhealthy" not in rendered
    assert "198.51.100.8" not in rendered
    assert result["summary"]["potential_conflict_count"] == 1


def test_conflict_detector_ignores_old_or_single_source_values(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    snapshot["correlations"][0]["evidence"] = [
        {
            "source": "dns_answer",
            "observation_key": "resolver_health",
            "observation_value": "healthy",
            "timestamp": "2027-01-02T10:00:00+00:00",
        },
        {
            "source": "health_alert",
            "observation_key": "resolver_health",
            "observation_value": "unhealthy",
            "timestamp": "2027-01-02T10:30:00+00:00",
        },
    ]
    _save(db, "Synthetic stale observations", snapshot)

    result = assess_cross_layer_evidence_quality(db_path=db)
    assert result["summary"]["potential_conflict_count"] == 0
    assert result["case_assessments"][0]["conflicting_observations"]["status"] == (
        "not_observed_or_not_assessable"
    )


def test_observation_quality_reports_timestamp_coverage_and_repetition(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    evidence = {
        "source": "dns_answer",
        "signal": "dns_answer_observed",
        "timestamp": "2027-01-02T10:00:00Z",
    }
    snapshot["correlations"][0]["evidence"] = [
        evidence,
        dict(evidence),
        {
            "source": "health_alert",
            "signal": "health_alert",
            "timestamp": "not-a-timestamp",
        },
        {
            "source": "lan_discovery",
            "signal": "host_newly_observed",
        },
    ]
    _save(db, "Synthetic evidence quality case", snapshot)

    result = assess_cross_layer_evidence_quality(db_path=db)
    quality = result["case_assessments"][0]["observation_quality"]

    assert quality["observation_count"] == 4
    assert quality["timestamp_quality"] == {
        "status": "partial",
        "timestamped_count": 3,
        "valid_timestamp_count": 2,
        "missing_or_invalid_count": 2,
    }
    assert quality["repetition"]["repeated_label_groups"] == 1
    assert quality["repetition"]["additional_repeated_observations"] == 1
    assert quality["source_reliability"]["status"] == "not_assessed"


def test_observation_quality_handles_naive_and_offset_timestamps(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    snapshot["correlations"][0]["evidence"] = [
        {
            "source": "dns_answer",
            "signal": "answer",
            "timestamp": "2027-01-02T10:00:00",
        },
        {
            "source": "health_alert",
            "signal": "alert",
            "timestamp": "2027-01-02T10:05:00+00:00",
        },
    ]
    _save(db, "Synthetic timestamp case", snapshot)

    result = assess_cross_layer_evidence_quality(db_path=db)
    quality = result["case_assessments"][0]["observation_quality"]

    assert quality["timestamp_quality"]["status"] == "complete"
    assert quality["time_span"]["seconds"] == 300
