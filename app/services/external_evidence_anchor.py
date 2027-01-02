"""Privacy-minimised export packages for independent evidence anchoring.

This module prepares a digest-only record for an operator-controlled external
immutable store. It does not transmit data or claim that anchoring occurred.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

from app.services.cross_layer_cases import (
    _database_path,
    verify_cross_layer_case_provenance,
)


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
                "No external anchor package is issued unless the local snapshot matches its manifest.",
                "This function does not contact or write to an external service.",
            ],
        }

    digest = verification["original_snapshot_sha256"]
    captured_at = verification["captured_at"]
    manifest_version = verification["manifest_version"]
    anchor_reference = hashlib.sha256(
        f"nexus-anchor-v1:{digest}:{captured_at}:{manifest_version}".encode("utf-8")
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
            "Store this exact payload in a separately administered immutable or append-only system.",
            "Retain the external system's own timestamp and immutable object/version reference.",
            "Keep the exported payload and external storage receipt for later comparison.",
            "Do not upload the original snapshot, case notes, IP addresses, or evidence payload for anchoring.",
        ],
        "limitations": [
            "Package generation is not proof of external storage or timestamping.",
            "The external store must be administered separately from the NEXUS database.",
            "SHA-256 proves digest equality only; it does not prove observation accuracy or source authenticity.",
            "A party able to replace both the local data and the external anchor can defeat this control.",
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
            "This compares retrieved payload content; it does not authenticate the external provider.",
            "Obtain the payload from the independently administered store, not from the local database.",
        ],
    }
