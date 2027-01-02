"""Tests for explicit registry matching of evidence source references."""

from datetime import UTC, datetime

from app.services.evidence_source_matching import match_evidence_to_trusted_source
from app.services.trusted_evidence_sources import (
    register_trusted_evidence_source,
    review_trusted_evidence_source,
)


def _register(db_path, source_id="synthetic-dns", category="dns_answer"):
    register_trusted_evidence_source(
        source_id,
        category,
        "Synthetic lab source",
        "manual_document_review",
        "2026-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
        db_path,
    )


def test_category_alone_never_matches_a_registry_source(tmp_path):
    db_path = tmp_path / "registry.db"
    _register(db_path)
    result = match_evidence_to_trusted_source("dns_answer", None, db_path)
    assert result["trust_status"] == "source_identity_not_provided"
    assert result["trusted_source"] is False


def test_pending_source_is_not_trusted(tmp_path):
    db_path = tmp_path / "registry.db"
    _register(db_path)
    result = match_evidence_to_trusted_source("dns_answer", "synthetic-dns", db_path)
    assert result["trust_status"] == "source_pending_review"
    assert result["trusted_source"] is False


def test_operator_reviewed_matching_source_gets_attestation_label_only(tmp_path):
    db_path = tmp_path / "registry.db"
    _register(db_path)
    review_trusted_evidence_source("synthetic-dns", "operator_verified", db_path=db_path)
    result = match_evidence_to_trusted_source(
        "dns_answer",
        "synthetic-dns",
        db_path,
        datetime(2027, 1, 1, tzinfo=UTC),
    )
    assert result["trust_status"] == "operator_attested_match"
    assert result["trusted_source"] is True
    assert result["identity_verified"] is False
    assert result["integrity_verified"] is False
    assert result["assurance"] == "operator_attestation_only"


def test_category_mismatch_and_unknown_source_are_not_trusted(tmp_path):
    db_path = tmp_path / "registry.db"
    _register(db_path)
    mismatch = match_evidence_to_trusted_source("health_alert", "synthetic-dns", db_path)
    unknown = match_evidence_to_trusted_source("dns_answer", "unregistered", db_path)
    assert mismatch["trust_status"] == "source_category_mismatch"
    assert mismatch["trusted_source"] is False
    assert unknown["trust_status"] == "source_not_registered"
    assert unknown["trusted_source"] is False


def test_expired_source_is_not_trusted(tmp_path):
    db_path = tmp_path / "registry.db"
    _register(db_path)
    review_trusted_evidence_source("synthetic-dns", "operator_verified", db_path=db_path)
    result = match_evidence_to_trusted_source(
        "dns_answer",
        "synthetic-dns",
        db_path,
        datetime(2031, 1, 1, tzinfo=UTC),
    )
    assert result["trust_status"] == "source_outside_validity_window"
    assert result["trusted_source"] is False


def test_missing_registry_is_reported_without_trusting_source(tmp_path):
    result = match_evidence_to_trusted_source(
        "dns_answer", "synthetic-dns", tmp_path / "missing.db"
    )
    assert result["trust_status"] == "registry_unavailable"
    assert result["trusted_source"] is False
