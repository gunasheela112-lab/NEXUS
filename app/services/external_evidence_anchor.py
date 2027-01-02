"""Privacy-minimised export packages for independent evidence anchoring.

This module prepares a digest-only record for an operator-controlled external
immutable store. It does not transmit data or claim that anchoring occurred.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

from app.services.cross_layer_cases import verify_cross_layer_case_provenance


def build_external_anchor_package(
    case_id: int,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Build a digest-only package after confirming the local snapshot matches."""
    verification = verify_cross_layer_case_provenance(case_id, db_path=db_path)
    if not verification.get("integrity_match"):
        return {
            "available": False,
            "status": "local_integrity_not_verified",
            "local_status": verification.get("status", "provenance_unavailable"),
            "external_anchor_created": False,
            "limitations": [
                "No external anchor package is issued unless the local snapshot "
                "matches its manifest.",
                "This function does not contact or write to an external service.",
            ],
        }

    digest = verification["original_snapshot_sha256"]
    captured_at = verification["captured_at"]
    manifest_version = verification["manifest_version"]
    anchor_reference = hashlib.sha256(
        f"nexus-anchor-v1:{digest}:{captured_at}:{manifest_version}".encode()
    ).hexdigest()
    payload = {
        "format": "nexus-external-anchor-v1",
        "hash_algorithm": "sha256",
        "snapshot_digest": digest,
        "manifest_version": manifest_version,
        "captured_at": captured_at,
        "anchor_reference": anchor_reference,
    }
    canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return {
        "available": True,
        "status": "ready_for_external_storage",
        "external_anchor_created": False,
        "payload": payload,
        "payload_sha256": hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest(),
        "privacy": {
            "includes_case_id": False,
            "includes_case_title_or_notes": False,
            "includes_entity_identifiers": False,
            "includes_evidence_payload": False,
        },
        "instructions": [
            "Store this exact payload in a separately administered immutable "
            "or append-only system.",
            "Retain the external system's own timestamp and immutable "
            "object/version reference.",
            "Keep the exported payload and external storage receipt for later comparison.",
            "Do not upload the original snapshot, case notes, IP addresses, "
            "or evidence payload for anchoring.",
        ],
        "limitations": [
            "Package generation is not proof of external storage or timestamping.",
            "The external store must be administered separately from the NEXUS database.",
            "SHA-256 proves digest equality only; it does not prove observation "
            "accuracy or source authenticity.",
            "A party able to replace both the local data and the external anchor "
            "can defeat this control.",
        ],
    }


def verify_external_anchor_payload(
    case_id: int,
    external_payload: object,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compare an independently retrieved anchor payload with the current local case."""
    expected = build_external_anchor_package(case_id, db_path=db_path)
    if not expected.get("available"):
        return {
            "available": False,
            "status": "local_integrity_not_verified",
            "anchor_match": False,
        }
    if not isinstance(external_payload, dict):
        return {"available": True, "status": "invalid_external_payload", "anchor_match": False}
    expected_payload = expected["payload"]
    supplied = {
        key: external_payload.get(key)
        for key in expected_payload
    }
    matches = supplied == expected_payload
    return {
        "available": True,
        "status": "external_anchor_match" if matches else "external_anchor_mismatch",
        "anchor_match": matches,
        "anchor_reference": expected_payload["anchor_reference"],
        "limitations": [
            "This compares retrieved payload content; it does not authenticate "
            "the external provider.",
            "Obtain the payload from the independently administered store, "
            "not from the local database.",
        ],
    }


def verify_external_anchor_receipt(
    case_id: int,
    receipt: object,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Validate receipt structure and digest consistency without claiming authenticity."""
    from datetime import datetime

    package = build_external_anchor_package(case_id, db_path=db_path)
    if not package.get("available"):
        return {
            "available": False,
            "status": "local_integrity_not_verified",
            "receipt_consistent": False,
            "receipt_authenticated": False,
        }
    if not isinstance(receipt, dict):
        return {
            "available": True,
            "status": "invalid_receipt",
            "receipt_consistent": False,
            "receipt_authenticated": False,
            "reasons": ["Receipt must be a JSON object."],
        }

    required = (
        "format",
        "provider",
        "object_reference",
        "object_version",
        "stored_at",
        "payload_sha256",
        "retention_mode",
    )
    reasons = []
    for field in required:
        value = receipt.get(field)
        if not isinstance(value, str) or not value.strip():
            reasons.append(f"{field} must be a non-empty string.")

    if receipt.get("format") != "nexus-external-anchor-receipt-v1":
        reasons.append("Unsupported receipt format.")
    if isinstance(receipt.get("provider"), str) and len(receipt["provider"]) > 100:
        reasons.append("provider exceeds 100 characters.")
    for field in ("object_reference", "object_version"):
        value = receipt.get(field)
        if isinstance(value, str) and len(value) > 500:
            reasons.append(f"{field} exceeds 500 characters.")
    if isinstance(receipt.get("retention_mode"), str) and receipt["retention_mode"] not in {
        "immutable",
        "append_only",
        "unspecified",
    }:
        reasons.append("retention_mode must be immutable, append_only, or unspecified.")

    stored_at = receipt.get("stored_at")
    if isinstance(stored_at, str) and stored_at.strip():
        try:
            parsed = datetime.fromisoformat(stored_at.replace("Z", "+00:00"))
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                reasons.append("stored_at must include a timezone.")
        except ValueError:
            reasons.append("stored_at must be a valid ISO 8601 timestamp.")

    supplied_digest = receipt.get("payload_sha256")
    if isinstance(supplied_digest, str):
        if len(supplied_digest) != 64 or any(
            character not in "0123456789abcdef" for character in supplied_digest
        ):
            reasons.append("payload_sha256 must be a lowercase SHA-256 hex digest.")
        elif supplied_digest != package["payload_sha256"]:
            reasons.append("Receipt digest does not match the generated anchor payload.")

    retention_until = receipt.get("retention_until")
    if retention_until is not None:
        if not isinstance(retention_until, str):
            reasons.append("retention_until must be an ISO 8601 timestamp when supplied.")
        else:
            try:
                parsed_until = datetime.fromisoformat(retention_until.replace("Z", "+00:00"))
                if parsed_until.tzinfo is None or parsed_until.utcoffset() is None:
                    reasons.append("retention_until must include a timezone.")
            except ValueError:
                reasons.append("retention_until must be a valid ISO 8601 timestamp.")

    if reasons:
        return {
            "available": True,
            "status": "receipt_inconsistent",
            "receipt_consistent": False,
            "receipt_authenticated": False,
            "reasons": reasons,
        }

    return {
        "available": True,
        "status": "receipt_consistent_unverified",
        "receipt_consistent": True,
        "receipt_authenticated": False,
        "provider": receipt["provider"],
        "object_reference": receipt["object_reference"],
        "object_version": receipt["object_version"],
        "stored_at": receipt["stored_at"],
        "retention_mode": receipt["retention_mode"],
        "retention_until": retention_until,
        "payload_sha256_matches": True,
        "limitations": [
            "Receipt fields are operator/provider-supplied and are not "
            "cryptographically authenticated.",
            "A matching digest proves payload equality only, not that the provider stored it.",
            "Provider identity, timestamp accuracy, object immutability, and "
            "retention must be verified independently.",
            "No external provider API or network request is used.",
        ],
    }


def _canonical_receipt_bytes(receipt: dict[str, Any]) -> bytes:
    """Serialize receipt fields deterministically, excluding its detached signature."""
    unsigned = {
        key: value
        for key, value in receipt.items()
        if key != "signature"
    }
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def verify_external_anchor_receipt_signature(
    receipt: object,
    trusted_public_keys: dict[str, str],
) -> dict[str, Any]:
    """Verify a detached Ed25519 receipt signature against an operator-trusted keyring.

    Public keys are Base64-encoded raw Ed25519 public keys, indexed by key ID.
    The keyring must come from trusted local configuration, not from the receipt.
    """
    import base64
    import binascii

    if not isinstance(receipt, dict):
        return {
            "status": "invalid_receipt",
            "signature_verified": False,
            "receipt_authenticated": False,
        }
    if not isinstance(trusted_public_keys, dict) or not trusted_public_keys:
        return {
            "status": "trusted_key_unavailable",
            "signature_verified": False,
            "receipt_authenticated": False,
        }

    key_id = receipt.get("signature_key_id")
    algorithm = receipt.get("signature_algorithm")
    signature_text = receipt.get("signature")
    if not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 100:
        return {
            "status": "invalid_signature_metadata",
            "signature_verified": False,
            "receipt_authenticated": False,
        }
    if algorithm != "Ed25519":
        return {
            "status": "unsupported_signature_algorithm",
            "signature_verified": False,
            "receipt_authenticated": False,
        }
    if not isinstance(signature_text, str) or not signature_text:
        return {
            "status": "signature_missing",
            "signature_verified": False,
            "receipt_authenticated": False,
        }

    encoded_public_key = trusted_public_keys.get(key_id)
    if not isinstance(encoded_public_key, str) or not encoded_public_key:
        return {
            "status": "trusted_key_not_found",
            "signature_verified": False,
            "receipt_authenticated": False,
        }

    try:
        public_key_bytes = base64.b64decode(encoded_public_key, validate=True)
        signature = base64.b64decode(signature_text, validate=True)
        if len(public_key_bytes) != 32 or len(signature) != 64:
            raise ValueError("Invalid Ed25519 key or signature length.")
        signed_bytes = _canonical_receipt_bytes(receipt)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        public_key.verify(signature, signed_bytes)
    except (ValueError, binascii.Error, TypeError):
        return {
            "status": "signature_invalid",
            "signature_verified": False,
            "receipt_authenticated": False,
        }
    except Exception as exc:
        from cryptography.exceptions import InvalidSignature

        if isinstance(exc, InvalidSignature):
            return {
                "status": "signature_invalid",
                "signature_verified": False,
                "receipt_authenticated": False,
            }
        raise

    return {
        "status": "signature_verified",
        "signature_verified": True,
        "receipt_authenticated": True,
        "signature_algorithm": "Ed25519",
        "signature_key_id": key_id,
        "limitations": [
            "Verification authenticates the signed receipt under the configured "
            "trusted public key.",
            "It does not independently prove provider operation, storage "
            "retention, or timestamp accuracy.",
            "Trust depends on secure out-of-band distribution and protection "
            "of the public-key configuration.",
            "The corresponding private signing key must remain outside NEXUS "
            "and must never be committed.",
        ],
    }


def verify_external_anchor_end_to_end(
    case_id: int,
    receipt: object,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify local provenance, receipt consistency, and trusted-key signature together.

    A successful result means the current local snapshot is intact, the supplied
    receipt describes the expected anchor payload, and its signature verifies
    under an active operator-approved public key.
    """
    consistency = verify_external_anchor_receipt(case_id, receipt, db_path=db_path)
    if not consistency.get("available") or not consistency.get("receipt_consistent"):
        return {
            "available": consistency.get("available", False),
            "status": consistency.get("status", "receipt_inconsistent"),
            "local_integrity_verified": consistency.get("available") is True,
            "receipt_consistent": False,
            "signature_verified": False,
            "receipt_authenticated": False,
            "external_anchor_verified": False,
            "consistency_status": consistency.get("status"),
            "signature_status": "not_attempted",
            "reasons": consistency.get("reasons", []),
            "limitations": [
                "End-to-end verification stops when local provenance or receipt consistency fails."
            ],
        }

    from app.services.trusted_external_anchor_keys import (
        verify_external_anchor_receipt_with_registry,
    )

    signature = verify_external_anchor_receipt_with_registry(receipt, db_path=db_path)
    signature_verified = signature.get("signature_verified") is True
    return {
        "available": True,
        "status": (
            "external_anchor_verified"
            if signature_verified
            else "receipt_consistent_signature_unverified"
        ),
        "local_integrity_verified": True,
        "receipt_consistent": True,
        "signature_verified": signature_verified,
        "receipt_authenticated": signature_verified,
        "external_anchor_verified": signature_verified,
        "consistency_status": consistency["status"],
        "signature_status": signature.get("status", "signature_verification_unavailable"),
        "signature_algorithm": signature.get("signature_algorithm"),
        "signature_key_id": signature.get("signature_key_id"),
        "anchor_reference": build_external_anchor_package(
            case_id, db_path=db_path
        )["payload"]["anchor_reference"],
        "provider": consistency.get("provider"),
        "object_reference": consistency.get("object_reference"),
        "object_version": consistency.get("object_version"),
        "stored_at": consistency.get("stored_at"),
        "retention_mode": consistency.get("retention_mode"),
        "retention_until": consistency.get("retention_until"),
        "limitations": [
            "A valid signature authenticates receipt content under the configured "
            "trusted public key.",
            "This does not independently prove that the provider stored the object "
            "or enforced retention.",
            "Provider identity depends on out-of-band verification of the "
            "public-key fingerprint.",
            "Timestamp accuracy and retention enforcement require independent "
            "provider or trusted timestamp evidence.",
            "The local SQLite key registry and its audit table are not tamper-proof "
            "against database administrators.",
            "No external provider API or network request is performed.",
        ],
    }
