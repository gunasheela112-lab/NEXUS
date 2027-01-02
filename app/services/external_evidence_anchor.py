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
