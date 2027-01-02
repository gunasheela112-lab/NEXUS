"""Operator-managed trusted public keys for external anchor receipt verification.

Only public Ed25519 keys are stored. Private signing keys remain with external
providers and must never be imported into or committed to NEXUS.
"""

import base64
import hashlib
import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ALLOWED_REVIEW_OUTCOMES = {"activate", "reject", "needs_review"}


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a timezone-aware ISO 8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be a valid ISO 8601 timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone.")
    return parsed.astimezone(UTC)


def _ensure(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS trusted_external_anchor_keys (
            key_id TEXT PRIMARY KEY,
            algorithm TEXT NOT NULL,
            public_key_b64 TEXT NOT NULL,
            fingerprint_sha256 TEXT NOT NULL,
            valid_from TEXT NOT NULL,
            valid_until TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            reviewed_at TEXT,
            review_notes TEXT NOT NULL DEFAULT ''
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS trusted_external_anchor_key_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_id TEXT NOT NULL,
            action TEXT NOT NULL,
            detail_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS external_anchor_key_audit_no_update
        BEFORE UPDATE ON trusted_external_anchor_key_audit
        BEGIN SELECT RAISE(ABORT, 'External anchor key audit is append-only.'); END"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS external_anchor_key_audit_no_delete
        BEFORE DELETE ON trusted_external_anchor_key_audit
        BEGIN SELECT RAISE(ABORT, 'External anchor key audit is append-only.'); END"""
    )


def register_external_anchor_public_key(
    key_id: str,
    public_key_b64: str,
    valid_from: str,
    valid_until: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Register an Ed25519 public key as pending review; never activate on registration."""
    key_id = key_id.strip() if isinstance(key_id, str) else ""
    if not key_id or len(key_id) > 100:
        raise ValueError("key_id must contain 1 to 100 characters.")
    if not isinstance(public_key_b64, str) or not public_key_b64:
        raise ValueError("public_key_b64 must be a Base64-encoded Ed25519 public key.")
    try:
        raw_key = base64.b64decode(public_key_b64, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("public_key_b64 must be valid Base64.") from exc
    if len(raw_key) != 32:
        raise ValueError("Ed25519 public keys must decode to exactly 32 bytes.")
    start = _timestamp(valid_from, "valid_from")
    end = _timestamp(valid_until, "valid_until")
    if end <= start:
        raise ValueError("valid_until must be later than valid_from.")

    fingerprint = hashlib.sha256(raw_key).hexdigest()
    now = datetime.now(UTC).isoformat()
    record = {
        "key_id": key_id,
        "algorithm": "Ed25519",
        "fingerprint_sha256": fingerprint,
        "valid_from": start.isoformat(),
        "valid_until": end.isoformat(),
        "status": "pending_review",
        "created_at": now,
        "trusted": False,
    }
    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        try:
            connection.execute(
                """INSERT INTO trusted_external_anchor_keys
                (key_id, algorithm, public_key_b64, fingerprint_sha256,
                 valid_from, valid_until, status, created_at, reviewed_at, review_notes)
                VALUES (?, 'Ed25519', ?, ?, ?, ?, 'pending_review', ?, NULL, '')""",
                (key_id, public_key_b64, fingerprint, start.isoformat(), end.isoformat(), now),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError("Key ID is already registered.") from exc
        connection.execute(
            """INSERT INTO trusted_external_anchor_key_audit
            (key_id, action, detail_json, created_at) VALUES (?, 'registered', ?, ?)""",
            (key_id, json.dumps(record, sort_keys=True), now),
        )
    return record


def review_external_anchor_public_key(
    key_id: str,
    outcome: str,
    review_notes: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Activate, reject, or return a key to review after out-of-band fingerprint checks."""
    if outcome not in ALLOWED_REVIEW_OUTCOMES:
        raise ValueError("Unsupported key review outcome.")
    notes = review_notes.strip() if isinstance(review_notes, str) else ""
    if len(notes) > 2000:
        raise ValueError("Review notes must be 2000 characters or fewer.")
    path = _database_path(db_path)
    now = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        row = connection.execute(
            "SELECT fingerprint_sha256, status FROM trusted_external_anchor_keys WHERE key_id = ?",
            (key_id,),
        ).fetchone()
        if row is None:
            raise LookupError("External anchor public key was not found.")
        connection.execute(
            """UPDATE trusted_external_anchor_keys
            SET status = ?, reviewed_at = ?, review_notes = ? WHERE key_id = ?""",
            (outcome, now, notes, key_id),
        )
        connection.execute(
            """INSERT INTO trusted_external_anchor_key_audit
            (key_id, action, detail_json, created_at) VALUES (?, 'reviewed', ?, ?)""",
            (
                key_id,
                json.dumps(
                    {
                        "outcome": outcome,
                        "fingerprint_sha256": row[0],
                        "previous_status": row[1],
                        "notes": notes,
                    },
                    sort_keys=True,
                ),
                now,
            ),
        )
    return {
        "key_id": key_id,
        "fingerprint_sha256": row[0],
        "status": outcome,
        "trusted": outcome == "activate",
        "reviewed_at": now,
        "assurance": "operator_attestation_of_out_of_band_key_fingerprint",
    }


def revoke_external_anchor_public_key(
    key_id: str,
    reason: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Immediately revoke a key and retain an audit event."""
    reason = reason.strip() if isinstance(reason, str) else ""
    if not reason or len(reason) > 2000:
        raise ValueError("A revocation reason of 1 to 2000 characters is required.")
    path = _database_path(db_path)
    now = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        row = connection.execute(
            "SELECT fingerprint_sha256, status FROM trusted_external_anchor_keys WHERE key_id = ?",
            (key_id,),
        ).fetchone()
        if row is None:
            raise LookupError("External anchor public key was not found.")
        connection.execute(
            """UPDATE trusted_external_anchor_keys
            SET status = 'revoked', reviewed_at = ?, review_notes = ? WHERE key_id = ?""",
            (now, reason, key_id),
        )
        connection.execute(
            """INSERT INTO trusted_external_anchor_key_audit
            (key_id, action, detail_json, created_at) VALUES (?, 'revoked', ?, ?)""",
            (
                key_id,
                json.dumps(
                    {"fingerprint_sha256": row[0], "previous_status": row[1], "reason": reason},
                    sort_keys=True,
                ),
                now,
            ),
        )
    return {"key_id": key_id, "status": "revoked", "trusted": False, "revoked_at": now}


def list_external_anchor_public_keys(
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """List key metadata without exposing encoded public-key material."""
    path = _database_path(db_path)
    if not path.exists():
        return {"available": True, "count": 0, "keys": []}
    now = datetime.now(UTC)
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        rows = connection.execute(
            """SELECT key_id, algorithm, fingerprint_sha256, valid_from, valid_until,
            status, created_at, reviewed_at FROM trusted_external_anchor_keys
            ORDER BY key_id"""
        ).fetchall()
    keys = []
    for row in rows:
        start = _timestamp(row[3], "valid_from")
        end = _timestamp(row[4], "valid_until")
        current = start <= now < end
        keys.append(
            {
                "key_id": row[0],
                "algorithm": row[1],
                "fingerprint_sha256": row[2],
                "valid_from": row[3],
                "valid_until": row[4],
                "status": row[5],
                "validity_status": "currently_valid" if current else "not_currently_valid",
                "trusted": row[5] == "activate" and current,
                "created_at": row[6],
                "reviewed_at": row[7],
            }
        )
    return {"available": True, "count": len(keys), "keys": keys}


def get_active_external_anchor_public_keys(
    db_path: str | Path | None = None,
) -> dict[str, str]:
    """Return only currently valid, explicitly activated public keys for verification."""
    path = _database_path(db_path)
    if not path.exists():
        return {}
    now = datetime.now(UTC)
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        rows = connection.execute(
            """SELECT key_id, public_key_b64, valid_from, valid_until
            FROM trusted_external_anchor_keys WHERE status = 'activate'"""
        ).fetchall()
    return {
        row[0]: row[1]
        for row in rows
        if _timestamp(row[2], "valid_from") <= now < _timestamp(row[3], "valid_until")
    }


def verify_external_anchor_receipt_with_registry(
    receipt: object,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify a receipt using only active keys in the local trusted-key registry."""
    from app.services.external_evidence_anchor import verify_external_anchor_receipt_signature

    keyring = get_active_external_anchor_public_keys(db_path=db_path)
    return verify_external_anchor_receipt_signature(receipt, keyring)
