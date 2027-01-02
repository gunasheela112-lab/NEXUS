"""Tests for cross-layer case activity trend comparisons."""

import json

import pytest

from app.services.cross_layer_case_activity_trends import (
    analyse_cross_layer_case_activity_trends,
)
from app.services.cross_layer_cases import create_cross_layer_case


def _snapshot(signal="dns_answer_observed", source="dns_answer", entity="198.51.100.8"):
    return {
        "available": True,
        "evidence_count": 1,
        "source_counts": {source: 1},
        "correlation_count": 1,
        "correlations": [{
            "entity": entity,
            "evidence": [{"source": source, "signal": signal}],
        }],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }


def _save(db, title, snapshot):
    return create_cross_layer_case(title, snapshot, db_path=db)


def test_requires_two_saved_cases(tmp_path):
    db = tmp_path / "nexus.db"
    _save(db, "Synthetic only case", _snapshot())
    result = analyse_cross_layer_case_activity_trends(db_path=db)
    assert result["available"] is False
    assert result["signal_comparisons"] == []


def test_compares_per_case_signal_rates_and_direction(tmp_path):
    db = tmp_path / "nexus.db"
    _save(db, "Synthetic older one", _snapshot())
    _save(db, "Synthetic older two", _snapshot())
    _save(db, "Synthetic newer one", _snapshot("port_change", "lan_discovery"))
    _save(db, "Synthetic newer two", _snapshot("port_change", "lan_discovery"))

    result = analyse_cross_layer_case_activity_trends(db_path=db)
    by_signal = {item["signal"]: item for item in result["signal_comparisons"]}

    assert result["available"] is True
    assert result["windows"]["older"]["case_count"] == 2
    assert result["windows"]["newer"]["case_count"] == 2
    assert by_signal["dns_answer:dns_answer_observed"]["direction"] == "decreased"
    assert by_signal["lan_discovery:port_change"]["direction"] == "increased"
    assert by_signal["lan_discovery:port_change"]["change_percentage_points"] == 100.0


def test_response_omits_entities_titles_and_evidence(tmp_path):
    db = tmp_path / "nexus.db"
    _save(db, "Synthetic sensitive title A", _snapshot(entity="198.51.100.8"))
    _save(db, "Synthetic sensitive title B", _snapshot(entity="203.0.113.9"))

    result = analyse_cross_layer_case_activity_trends(db_path=db)
    rendered = json.dumps(result)
    assert "198.51.100.8" not in rendered
    assert "203.0.113.9" not in rendered
    assert "Synthetic sensitive title" not in rendered
    assert '"entity"' not in rendered
    assert '"evidence"' not in rendered


def test_validates_limit(tmp_path):
    with pytest.raises(ValueError, match="limit"):
        analyse_cross_layer_case_activity_trends(limit=1, db_path=tmp_path / "nexus.db")
    with pytest.raises(ValueError, match="limit"):
        analyse_cross_layer_case_activity_trends(limit=101, db_path=tmp_path / "nexus.db")
