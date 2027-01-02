"""Tests for local collector source identity configuration."""

from app.services.collector_source_identity import configured_collector_source_id


def test_reads_explicit_local_collector_identity(monkeypatch):
    monkeypatch.setenv("NEXUS_SOURCE_ID_DNS_ANSWER", "lab-dns-resolver")
    assert configured_collector_source_id("dns_answer") == "lab-dns-resolver"


def test_missing_or_blank_identity_fails_closed(monkeypatch):
    monkeypatch.delenv("NEXUS_SOURCE_ID_DNS_ANSWER", raising=False)
    assert configured_collector_source_id("dns_answer") is None
    monkeypatch.setenv("NEXUS_SOURCE_ID_DNS_ANSWER", "   ")
    assert configured_collector_source_id("dns_answer") is None


def test_untrusted_or_unknown_categories_are_never_mapped(monkeypatch):
    monkeypatch.setenv("NEXUS_SOURCE_ID_SECURITY_EVENT", "caller-event")
    assert configured_collector_source_id("security_event") is None
    assert configured_collector_source_id("unknown") is None


def test_rejects_overlong_and_control_character_values(monkeypatch):
    monkeypatch.setenv("NEXUS_SOURCE_ID_DNS_ANSWER", "x" * 121)
    assert configured_collector_source_id("dns_answer") is None
    monkeypatch.setenv("NEXUS_SOURCE_ID_DNS_ANSWER", "lab\nresolver")
    assert configured_collector_source_id("dns_answer") is None


def test_configured_identity_matches_registry_during_investigation(monkeypatch, tmp_path):
    from app.services import cross_layer_investigation as investigation
    from app.services.trusted_evidence_sources import (
        register_trusted_evidence_source,
        review_trusted_evidence_source,
    )

    db_path = tmp_path / "nexus-test.db"
    monkeypatch.setenv("NEXUS_SOURCE_ID_DNS_ANSWER", "synthetic-dns-collector")
    register_trusted_evidence_source(
        "synthetic-dns-collector",
        "dns_answer",
        "Synthetic local DNS collector",
        "manual_document_review",
        "2026-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
        db_path,
    )
    review_trusted_evidence_source(
        "synthetic-dns-collector", "operator_verified", db_path=db_path
    )
    monkeypatch.setattr(
        investigation,
        "get_dns_query_history",
        lambda **kwargs: {
            "count": 1,
            "events": [{"response_ips": ["198.51.100.20"]}],
        },
    )
    monkeypatch.setattr(
        investigation,
        "get_discovery_events",
        lambda **kwargs: {"available": False, "count": 0, "events": []},
    )
    monkeypatch.setattr(
        investigation,
        "build_service_exposure_intelligence",
        lambda **kwargs: {"available": False, "count": 0, "findings": []},
    )
    monkeypatch.setattr(
        investigation,
        "get_alert_history",
        lambda **kwargs: {"active": [], "active_count": 0},
    )
    captured = []
    monkeypatch.setattr(
        investigation,
        "correlate_evidence",
        lambda evidence: captured.extend(evidence) or {"count": 0, "correlations": []},
    )

    investigation.build_cross_layer_investigation(db_path=db_path)

    provenance = captured[0]["collection_provenance"]
    assert provenance["source_identity_configured"] is True
    assert provenance["source_registry_match"]["trust_status"] == "operator_attested_match"
    assert provenance["source_registry_match"]["trusted_source"] is True
    assert provenance["source_registry_match"]["identity_verified"] is False
    assert provenance["source_registry_match"]["integrity_verified"] is False
