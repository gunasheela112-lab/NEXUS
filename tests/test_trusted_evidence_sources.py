"""Tests for the local operator-managed trusted-source registry."""

import sqlite3

import pytest

from app.services.trusted_evidence_sources import (
    list_trusted_evidence_sources,
    register_trusted_evidence_source,
    review_trusted_evidence_source,
)


def _register(db_path, source_id="synthetic-dns"):
    return register_trusted_evidence_source(
        source_id=source_id,
        source_category="dns_answer",
        description="Synthetic lab DNS resolver",
        verification_method="manual_document_review",
        valid_from="2026-01-01T00:00:00Z",
        valid_until="2030-01-01T00:00:00Z",
        db_path=db_path,
    )


def test_registration_starts_pending_and_is_not_trusted(tmp_path):
    result = _register(tmp_path / "registry.db")
    assert result["review_status"] == "pending_review"
    assert result["trusted_source"] is False
    listed = list_trusted_evidence_sources(tmp_path / "registry.db")
    assert listed["count"] == 1
    assert listed["sources"][0]["trusted_source"] is False


def test_operator_review_is_required_before_trusted_status(tmp_path):
    db_path = tmp_path / "registry.db"
    _register(db_path)
    result = review_trusted_evidence_source(
        "synthetic-dns", "operator_verified", "Synthetic documentation reviewed.", db_path
    )
    assert result["trusted_source"] is True
    assert result["assurance"] == "operator_attestation_only"
    assert result["identity_verified"] is False
    assert result["integrity_verified"] is False
    assert list_trusted_evidence_sources(db_path)["sources"][0]["trusted_source"] is True


def test_expired_or_not_yet_valid_source_is_not_trusted(tmp_path):
    db_path = tmp_path / "registry.db"
    register_trusted_evidence_source(
        "expired-source",
        "dns_answer",
        "Expired synthetic source",
        "manual_document_review",
        "2020-01-01T00:00:00Z",
        "2021-01-01T00:00:00Z",
        db_path,
    )
    review_trusted_evidence_source("expired-source", "operator_verified", db_path=db_path)
    source = list_trusted_evidence_sources(db_path)["sources"][0]
    assert source["validity_status"] == "not_currently_valid"
    assert source["trusted_source"] is False


def test_invalid_registry_fields_are_rejected(tmp_path):
    with pytest.raises(ValueError, match="Unsupported source category"):
        register_trusted_evidence_source(
            "bad-source", "unknown", "Description", "manual_document_review",
            "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z", tmp_path / "registry.db"
        )
    with pytest.raises(ValueError, match="must include a timezone"):
        register_trusted_evidence_source(
            "bad-time", "dns_answer", "Description", "manual_document_review",
            "2026-01-01T00:00:00", "2030-01-01T00:00:00Z", tmp_path / "registry.db"
        )
    with pytest.raises(ValueError, match="later than"):
        register_trusted_evidence_source(
            "bad-window", "dns_answer", "Description", "manual_document_review",
            "2030-01-01T00:00:00Z", "2029-01-01T00:00:00Z", tmp_path / "registry.db"
        )


def test_duplicate_source_id_is_rejected(tmp_path):
    db_path = tmp_path / "registry.db"
    _register(db_path)
    with pytest.raises(ValueError, match="already registered"):
        _register(db_path)


def test_review_audit_is_append_only_for_normal_sql_operations(tmp_path):
    db_path = tmp_path / "registry.db"
    _register(db_path)
    with sqlite3.connect(db_path) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute("DELETE FROM trusted_evidence_source_audit")
