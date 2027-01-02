"""Local HMAC integrity seals for NEXUS evidence records.

This provides integrity checking for records sealed with a locally configured
shared secret. It is not a public-key signature or source authentication.
"""

import hashlib
import hmac
import json
import os
from typing import Any

ALGORITHM = "HMAC-SHA256"
SIGNATURE_FIELD = "integrity_seal"


def _configured_key() -> tuple[bytes | None, str | None, str]:
    secret = os.getenv("NEXUS_EVIDENCE_SIGNING_KEY", "")
    key_id = os.getenv("NEXUS_EVIDENCE_SIGNING_KEY_ID", "local-hmac-v1").strip()
    if not secret:
        return None, None, "signing_key_not_configured"
    key = secret.encode("utf-8")
    if len(key) < 32:
        return None, None, "signing_key_too_short"
    if not key_id or len(key_id) > 80 or any(ord(char) < 32 for char in key_id):
        return None, None, "signing_key_id_invalid"
    return key, key_id, "ready"


def _canonical_record(record: dict[str, Any]) -> bytes:
    payload = {key: value for key, value in record.items() if key != SIGNATURE_FIELD}
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def seal_evidence_record(record: dict[str, Any]) -> dict[str, Any]:
    """Return a copy with an HMAC seal, or an explicit unsealed status."""
    sealed = dict(record)
    key, key_id, status = _configured_key()
    if key is None or key_id is None:
        sealed[SIGNATURE_FIELD] = {
            "status": status,
            "algorithm": ALGORITHM,
            "key_id": None,
            "signature": None,
        }
        return sealed
    digest = hmac.new(key, _canonical_record(sealed), hashlib.sha256).hexdigest()
    sealed[SIGNATURE_FIELD] = {
        "status": "sealed",
        "algorithm": ALGORITHM,
        "key_id": key_id,
        "signature": digest,
    }
    return sealed


def verify_evidence_record(record: object) -> dict[str, Any]:
    """Verify a record against the currently configured local shared secret."""
    if not isinstance(record, dict):
        return {"integrity_status": "invalid_record", "integrity_verified": False}
    seal = record.get(SIGNATURE_FIELD)
    if not isinstance(seal, dict) or seal.get("status") != "sealed":
        return {"integrity_status": "seal_unavailable", "integrity_verified": False}
    key, key_id, status = _configured_key()
    if key is None or key_id is None:
        return {"integrity_status": status, "integrity_verified": False}
    if seal.get("algorithm") != ALGORITHM:
        return {"integrity_status": "unsupported_algorithm", "integrity_verified": False}
    if seal.get("key_id") != key_id:
        return {"integrity_status": "key_id_mismatch", "integrity_verified": False}
    supplied = seal.get("signature")
    if not isinstance(supplied, str) or len(supplied) != 64:
        return {"integrity_status": "malformed_signature", "integrity_verified": False}
    try:
        expected = hmac.new(key, _canonical_record(record), hashlib.sha256).hexdigest()
    except (TypeError, ValueError):
        return {"integrity_status": "record_not_canonicalisable", "integrity_verified": False}
    valid = hmac.compare_digest(supplied, expected)
    return {
        "integrity_status": "integrity_match" if valid else "integrity_mismatch",
        "integrity_verified": valid,
        "algorithm": ALGORITHM,
        "key_id": key_id,
    }
