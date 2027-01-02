"""Tests for privacy-minimised external anchor packages."""

import sqlite3

from app.services.cross_layer_cases import create_cross_layer_case
from app.services.external_evidence_anchor import (
    build_external_anchor_package,
    verify_external_anchor_payload,
)


def _snapshot():
    return {
        "available": True,
        "evidence_count": 1,
        "source_counts": {"dns_answer": 1},
        "correlations": [{"entity": "192.0.2.55", "sources": ["dns_answer"]}],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }


def test_anchor_package_contains_only_digest_metadata(tmp_path):
    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic private title", _snapshot(), db_path=db)

    result = build_external_anchor_package(created["id"], db_path=db)

    assert result["available"] is True
    assert result["external_anchor_created"] is False
    assert result["payload"]["format"] == "nexus-external-anchor-v1"
    assert len(result["payload"]["snapshot_digest"]) == 64
    assert result["privacy"]["includes_case_id"] is False
    assert result["privacy"]["includes_entity_identifiers"] is False
    assert "192.0.2.55" not in str(result)
    assert "Synthetic private title" not in str(result)


def test_external_payload_matches_and_detects_changed_digest(tmp_path):
    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic case", _snapshot(), db_path=db)
    package = build_external_anchor_package(created["id"], db_path=db)

    verified = verify_external_anchor_payload(
        created["id"], package["payload"], db_path=db
    )
    altered = dict(package["payload"], snapshot_digest="0" * 64)
    mismatch = verify_external_anchor_payload(created["id"], altered, db_path=db)

    assert verified["status"] == "external_anchor_match"
    assert verified["anchor_match"] is True
    assert mismatch["status"] == "external_anchor_mismatch"
    assert mismatch["anchor_match"] is False


def test_no_package_when_local_snapshot_has_changed(tmp_path):
    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic tamper case", _snapshot(), db_path=db)
    with sqlite3.connect(db) as connection:
        connection.execute(
            "UPDATE cross_layer_cases SET snapshot_json = ? WHERE id = ?",
            ('{"available":true,"evidence_count":99}', created["id"]),
        )

    result = build_external_anchor_package(created["id"], db_path=db)

    assert result["available"] is False
    assert result["status"] == "local_integrity_not_verified"
    assert result["external_anchor_created"] is False


def test_legacy_case_without_manifest_cannot_be_anchored(tmp_path):
    db = tmp_path / "nexus.db"
    with sqlite3.connect(db) as connection:
        connection.execute(
            """CREATE TABLE cross_layer_cases (
                id INTEGER PRIMARY KEY, snapshot_json TEXT NOT NULL
            )"""
        )
        connection.execute(
            "INSERT INTO cross_layer_cases (id, snapshot_json) VALUES (1, ?)",
            ('{"available":true}',),
        )

    result = build_external_anchor_package(1, db_path=db)
    assert result["available"] is False
    assert result["local_status"] == "provenance_unavailable"


def _receipt(payload_sha256):
    return {
        "format": "nexus-external-anchor-receipt-v1",
        "provider": "SyntheticArchive",
        "object_reference": "archive/anchors/object-001",
        "object_version": "version-7",
        "stored_at": "2027-01-02T09:30:00Z",
        "payload_sha256": payload_sha256,
        "retention_mode": "immutable",
        "retention_until": "2032-01-02T00:00:00Z",
    }


def test_receipt_digest_and_metadata_are_consistent_but_not_authenticated(tmp_path):
    from app.services.external_evidence_anchor import verify_external_anchor_receipt

    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic receipt case", _snapshot(), db_path=db)
    package = build_external_anchor_package(created["id"], db_path=db)

    result = verify_external_anchor_receipt(
        created["id"], _receipt(package["payload_sha256"]), db_path=db
    )

    assert result["status"] == "receipt_consistent_unverified"
    assert result["receipt_consistent"] is True
    assert result["receipt_authenticated"] is False
    assert result["payload_sha256_matches"] is True
    assert "192.0.2.55" not in str(result)


def test_receipt_with_wrong_digest_is_rejected(tmp_path):
    from app.services.external_evidence_anchor import verify_external_anchor_receipt

    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic bad receipt", _snapshot(), db_path=db)

    result = verify_external_anchor_receipt(
        created["id"], _receipt("0" * 64), db_path=db
    )

    assert result["status"] == "receipt_inconsistent"
    assert result["receipt_consistent"] is False
    assert any("does not match" in reason for reason in result["reasons"])


def test_receipt_requires_timezone_and_valid_retention_mode(tmp_path):
    from app.services.external_evidence_anchor import verify_external_anchor_receipt

    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic malformed receipt", _snapshot(), db_path=db)
    package = build_external_anchor_package(created["id"], db_path=db)
    receipt = _receipt(package["payload_sha256"])
    receipt["stored_at"] = "2027-01-02T09:30:00"
    receipt["retention_mode"] = "best-effort"

    result = verify_external_anchor_receipt(created["id"], receipt, db_path=db)

    assert result["status"] == "receipt_inconsistent"
    assert result["receipt_authenticated"] is False
    assert len(result["reasons"]) >= 2


def test_receipt_is_unavailable_when_local_snapshot_is_tampered(tmp_path):
    from app.services.external_evidence_anchor import verify_external_anchor_receipt

    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic changed receipt case", _snapshot(), db_path=db)
    package = build_external_anchor_package(created["id"], db_path=db)
    with sqlite3.connect(db) as connection:
        connection.execute(
            "UPDATE cross_layer_cases SET snapshot_json = ? WHERE id = ?",
            ('{"available":true,"evidence_count":8}', created["id"]),
        )

    result = verify_external_anchor_receipt(
        created["id"], _receipt(package["payload_sha256"]), db_path=db
    )

    assert result["status"] == "local_integrity_not_verified"
    assert result["receipt_consistent"] is False


def _signed_receipt():
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.services.external_evidence_anchor import _canonical_receipt_bytes

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    receipt = _receipt("a" * 64)
    receipt["signature_algorithm"] = "Ed25519"
    receipt["signature_key_id"] = "synthetic-archive-key-v1"
    receipt["signature"] = base64.b64encode(
        private_key.sign(_canonical_receipt_bytes(receipt))
    ).decode("ascii")
    keyring = {
        "synthetic-archive-key-v1": base64.b64encode(public_key).decode("ascii")
    }
    return receipt, keyring


def test_ed25519_receipt_signature_verifies_with_trusted_public_key():
    from app.services.external_evidence_anchor import verify_external_anchor_receipt_signature

    receipt, keyring = _signed_receipt()

    result = verify_external_anchor_receipt_signature(receipt, keyring)

    assert result["status"] == "signature_verified"
    assert result["signature_verified"] is True
    assert result["receipt_authenticated"] is True
    assert result["signature_algorithm"] == "Ed25519"


def test_ed25519_receipt_signature_detects_tampering():
    from app.services.external_evidence_anchor import verify_external_anchor_receipt_signature

    receipt, keyring = _signed_receipt()
    receipt["object_reference"] = "archive/anchors/changed-object"

    result = verify_external_anchor_receipt_signature(receipt, keyring)

    assert result["status"] == "signature_invalid"
    assert result["signature_verified"] is False
    assert result["receipt_authenticated"] is False


def test_ed25519_receipt_requires_operator_trusted_key():
    from app.services.external_evidence_anchor import verify_external_anchor_receipt_signature

    receipt, _ = _signed_receipt()

    missing_key = verify_external_anchor_receipt_signature(receipt, {})
    unknown_key = verify_external_anchor_receipt_signature(
        receipt, {"different-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
    )

    assert missing_key["status"] == "trusted_key_unavailable"
    assert unknown_key["status"] == "trusted_key_not_found"
    assert missing_key["receipt_authenticated"] is False
    assert unknown_key["receipt_authenticated"] is False


def test_ed25519_receipt_rejects_unsupported_algorithm():
    from app.services.external_evidence_anchor import verify_external_anchor_receipt_signature

    receipt, keyring = _signed_receipt()
    receipt["signature_algorithm"] = "RSA"

    result = verify_external_anchor_receipt_signature(receipt, keyring)

    assert result["status"] == "unsupported_signature_algorithm"
    assert result["receipt_authenticated"] is False


def _registered_signed_receipt(db_path, payload_sha256):
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.services.external_evidence_anchor import _canonical_receipt_bytes
    from app.services.trusted_external_anchor_keys import (
        register_external_anchor_public_key,
        review_external_anchor_public_key,
    )

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_key_b64 = base64.b64encode(public_key).decode("ascii")
    key_id = "synthetic-end-to-end-key"
    register_external_anchor_public_key(
        key_id,
        public_key_b64,
        "2026-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
        db_path,
    )
    review_external_anchor_public_key(
        key_id, "activate", "Synthetic fingerprint checked out-of-band.", db_path
    )
    receipt = _receipt(payload_sha256)
    receipt["signature_algorithm"] = "Ed25519"
    receipt["signature_key_id"] = key_id
    receipt["signature"] = base64.b64encode(
        private_key.sign(_canonical_receipt_bytes(receipt))
    ).decode("ascii")
    return receipt


def test_end_to_end_verification_requires_local_consistency_and_trusted_signature(tmp_path):
    from app.services.external_evidence_anchor import (
        verify_external_anchor_end_to_end,
    )

    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic end-to-end case", _snapshot(), db_path=db)
    package = build_external_anchor_package(created["id"], db_path=db)
    receipt = _registered_signed_receipt(db, package["payload_sha256"])

    result = verify_external_anchor_end_to_end(created["id"], receipt, db_path=db)

    assert result["status"] == "external_anchor_verified"
    assert result["local_integrity_verified"] is True
    assert result["receipt_consistent"] is True
    assert result["signature_verified"] is True
    assert result["receipt_authenticated"] is True
    assert result["external_anchor_verified"] is True
    assert result["provider"] == "SyntheticArchive"
    assert "192.0.2.55" not in str(result)


def test_end_to_end_verification_fails_closed_for_unsigned_or_untrusted_receipt(tmp_path):
    from app.services.external_evidence_anchor import verify_external_anchor_end_to_end

    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic untrusted receipt", _snapshot(), db_path=db)
    package = build_external_anchor_package(created["id"], db_path=db)
    receipt = _receipt(package["payload_sha256"])

    result = verify_external_anchor_end_to_end(created["id"], receipt, db_path=db)

    assert result["status"] == "receipt_consistent_signature_unverified"
    assert result["receipt_consistent"] is True
    assert result["signature_verified"] is False
    assert result["external_anchor_verified"] is False


def test_end_to_end_verification_rejects_signed_receipt_with_wrong_payload_digest(tmp_path):
    from app.services.external_evidence_anchor import verify_external_anchor_end_to_end

    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic mismatched receipt", _snapshot(), db_path=db)
    package = build_external_anchor_package(created["id"], db_path=db)
    receipt = _registered_signed_receipt(db, "0" * 64)

    result = verify_external_anchor_end_to_end(created["id"], receipt, db_path=db)

    assert result["status"] == "receipt_inconsistent"
    assert result["local_integrity_verified"] is True
    assert result["receipt_consistent"] is False
    assert result["signature_verified"] is False
    assert result["external_anchor_verified"] is False


def test_end_to_end_verification_rejects_tampered_local_snapshot(tmp_path):
    from app.services.external_evidence_anchor import verify_external_anchor_end_to_end

    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic tampered local case", _snapshot(), db_path=db)
    package = build_external_anchor_package(created["id"], db_path=db)
    receipt = _registered_signed_receipt(db, package["payload_sha256"])
    with sqlite3.connect(db) as connection:
        connection.execute(
            "UPDATE cross_layer_cases SET snapshot_json = ? WHERE id = ?",
            ('{"available":true,"evidence_count":77}', created["id"]),
        )

    result = verify_external_anchor_end_to_end(created["id"], receipt, db_path=db)

    assert result["status"] == "local_integrity_not_verified"
    assert result["local_integrity_verified"] is False
    assert result["external_anchor_verified"] is False
