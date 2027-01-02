"""Tests for conservative evidence source verification."""

from app.services.evidence_source_verification import (
    assess_evidence_source,
    assess_evidence_source_verification,
)


def test_known_source_categories_are_not_automatically_trusted():
    for source in ("dns_answer", "lan_discovery", "service_exposure", "health_alert"):
        result = assess_evidence_source(source)
        assert result["verification_status"] == "not_verified"
        assert result["trusted_source"] is False
        assert result["identity_verified"] is False
        assert result["integrity_verified"] is False


def test_caller_supplied_security_events_remain_unverified():
    result = assess_evidence_source("security_event")
    assert result["source_class"] == "caller_supplied"
    assert result["verification_status"] == "not_verified"
    assert result["trusted_source"] is False


def test_unknown_source_is_explicitly_unsupported():
    result = assess_evidence_source("unknown_custom_source")
    assert result["source_class"] == "unknown"
    assert result["verification_status"] == "unsupported_source"
    assert result["trusted_source"] is False


def test_summary_groups_sources_without_exposing_entities():
    result = assess_evidence_source_verification(
        [
            {"source": "dns_answer", "entity": "198.51.100.10"},
            {"source": "dns_answer", "entity": "198.51.100.11"},
            {"source": "security_event", "entity": "192.0.2.10"},
        ]
    )
    assert result["evidence_items_assessed"] == 3
    assert result["verified_evidence_items"] == 0
    assert result["unverified_evidence_items"] == 3
    assert result["trusted_source_categories"] == []
    assert all("entity" not in item for item in result["sources"])
    assert result["attack_confirmed"] is False


def test_empty_evidence_has_unavailable_summary():
    result = assess_evidence_source_verification([])
    assert result["available"] is False
    assert result["evidence_items_assessed"] == 0
    assert result["sources"] == []
