"""Tests for operator-managed external anchor public-key trust."""

import base64
import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.services.external_evidence_anchor import _canonical_receipt_bytes
from app.services.trusted_external_anchor_keys import (
    get_active_external_anchor_public_keys,
    list_external_anchor_public_keys,
    register_external_anchor_public_key,
    review_external_anchor_public_key,
    revoke_external_anchor_public_key,
    verify_external_anchor_receipt_with_registry,
)


def _keypair():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private_key, base64.b64encode(public_key).decode("ascii")


def _register(db_path, key_id="synthetic-provider-key"):
    _, public_key_b64 = _keypair()
    result = register_external_anchor_public_key(
        key_id,
        public_key_b64,
        "2026-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
        db_path,
    )
    return result, public_key_b64


def test_key_registration_is_pending_and_not_used_for_verification(tmp_path):
    db_path = tmp_path / "keys.db"
    registered, _ = _register(db_path)

    assert registered["status"] == "pending_review"
    assert registered["trusted"] is False
    assert get_active_external_anchor_public_keys(db_path) == {}
    listed = list_external_anchor_public_keys(db_path)
    assert listed["count"] == 1
    assert listed["keys"][0]["trusted"] is False
    assert "public_key_b64" not in listed["keys"][0]


def test_only_activated_current_key_enters_verification_keyring(tmp_path):
    db_path = tmp_path / "keys.db"
    _, public_key_b64 = _register(db_path)
    review = review_external_anchor_public_key(
        "synthetic-provider-key",
        "activate",
        "Synthetic fingerprint verified out-of-band.",
        db_path,
    )

    assert review["trusted"] is True
    assert get_active_external_anchor_public_keys(db_path) == {
        "synthetic-provider-key": public_key_b64
    }


def test_registry_verifier_accepts_signature_from_active_trusted_key(tmp_path):
    db_path = tmp_path / "keys.db"
    private_key, public_key_b64 = _keypair()
    register_external_anchor_public_key(
        "synthetic-provider-key",
        public_key_b64,
        "2026-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
        db_path,
    )
    review_external_anchor_public_key(
        "synthetic-provider-key", "activate", "Out-of-band check passed.", db_path
    )
    receipt = {
        "format": "nexus-external-anchor-receipt-v1",
        "provider": "SyntheticArchive",
        "object_reference": "archive/anchors/synthetic-001",
        "object_version": "version-1",
        "stored_at": "2027-01-01T00:00:00Z",
        "payload_sha256": "a" * 64,
        "retention_mode": "immutable",
        "signature_algorithm": "Ed25519",
        "signature_key_id": "synthetic-provider-key",
    }
    receipt["signature"] = base64.b64encode(
        private_key.sign(_canonical_receipt_bytes(receipt))
    ).decode("ascii")

    result = verify_external_anchor_receipt_with_registry(receipt, db_path)

    assert result["status"] == "signature_verified"
    assert result["receipt_authenticated"] is True


def test_revoked_key_is_removed_from_active_verification_keyring(tmp_path):
    db_path = tmp_path / "keys.db"
    _register(db_path)
    review_external_anchor_public_key(
        "synthetic-provider-key", "activate", "Synthetic review.", db_path
    )

    result = revoke_external_anchor_public_key(
        "synthetic-provider-key", "Synthetic key rotation.", db_path
    )

    assert result["status"] == "revoked"
    assert get_active_external_anchor_public_keys(db_path) == {}
    assert list_external_anchor_public_keys(db_path)["keys"][0]["trusted"] is False


def test_key_registration_rejects_invalid_key_and_duplicate_id(tmp_path):
    db_path = tmp_path / "keys.db"
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        register_external_anchor_public_key(
            "bad-key",
            base64.b64encode(b"short").decode("ascii"),
            "2026-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
            db_path,
        )
    _register(db_path)
    with pytest.raises(ValueError, match="already registered"):
        register_external_anchor_public_key(
            "synthetic-provider-key",
            base64.b64encode(b"x" * 32).decode("ascii"),
            "2026-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
            db_path,
        )


def test_key_audit_is_append_only_for_normal_sql_operations(tmp_path):
    db_path = tmp_path / "keys.db"
    _register(db_path)
    with sqlite3.connect(db_path) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute("DELETE FROM trusted_external_anchor_key_audit")
