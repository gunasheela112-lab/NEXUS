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


def test_conflicts_are_explicitly_not_assessed_and_entities_omitted(tmp_path):
    db = tmp_path / "nexus.db"
    _save(db, "Synthetic private case", _snapshot())
    result = assess_cross_layer_evidence_quality(db_path=db)

    rendered = json.dumps(result)
    assert "198.51.100.8" not in rendered
    assert "Synthetic private case" not in rendered
    assert result["case_assessments"][0]["conflicting_observations"]["status"] == "not_assessed"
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
