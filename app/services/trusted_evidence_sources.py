"""Local operator-managed registry for evidence source review."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.evidence_source_verification import SOURCE_CLASSES

ALLOWED_METHODS = {
    "manual_document_review",
    "certificate_fingerprint_check",
    "signed_record_verification",
    "authenticated_api_identity",
}
ALLOWED_REVIEW_OUTCOMES = {"operator_verified", "rejected", "needs_review"}


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _parse_timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a timezone-aware ISO 8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be a timezone-aware ISO 8601 timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone.")
    return parsed.astimezone(UTC)


def _ensure(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS trusted_evidence_sources (
            source_id TEXT PRIMARY KEY,
            source_category TEXT NOT NULL,
            description TEXT NOT NULL,
            verification_method TEXT NOT NULL,
            valid_from TEXT NOT NULL,
            valid_until TEXT NOT NULL,
            review_status TEXT NOT NULL,
            review_notes TEXT NOT NULL,
            reviewed_at TEXT,
            created_at TEXT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS trusted_evidence_source_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id TEXT NOT NULL,
            action TEXT NOT NULL,
            detail_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS trusted_source_audit_no_update
        BEFORE UPDATE ON trusted_evidence_source_audit
        BEGIN SELECT RAISE(ABORT, 'Trusted-source audit history is append-only.'); END"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS trusted_source_audit_no_delete
        BEFORE DELETE ON trusted_evidence_source_audit
        BEGIN SELECT RAISE(ABORT, 'Trusted-source audit history is append-only.'); END"""
    )


def register_trusted_evidence_source(
    source_id: str,
    source_category: str,
    description: str,
    verification_method: str,
    valid_from: str,
    valid_until: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Register a source for review; registration never grants trusted status."""
    source_id = source_id.strip() if isinstance(source_id, str) else ""
    description = description.strip() if isinstance(description, str) else ""
    if not source_id or len(source_id) > 120:
        raise ValueError("Source ID must contain 1 to 120 characters.")
    if not description or len(description) > 500:
        raise ValueError("Description must contain 1 to 500 characters.")
    if source_category not in SOURCE_CLASSES:
        raise ValueError("Unsupported source category.")
    if verification_method not in ALLOWED_METHODS:
        raise ValueError("Unsupported verification method.")
    start = _parse_timestamp(valid_from, "valid_from")
    end = _parse_timestamp(valid_until, "valid_until")
    if end <= start:
        raise ValueError("valid_until must be later than valid_from.")

    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC).isoformat()
    record = {
        "source_id": source_id,
        "source_category": source_category,
        "description": description,
        "verification_method": verification_method,
        "valid_from": start.isoformat(),
        "valid_until": end.isoformat(),
        "review_status": "pending_review",
        "trusted_source": False,
        "created_at": now,
    }
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        try:
            connection.execute(
                """INSERT INTO trusted_evidence_sources
                (source_id, source_category, description, verification_method,
                 valid_from, valid_until, review_status, review_notes, reviewed_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'pending_review', '', NULL, ?)""",
                (
                    source_id, source_category, description, verification_method,
                    start.isoformat(), end.isoformat(), now,
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError("Source ID is already registered.") from exc
        connection.execute(
            """INSERT INTO trusted_evidence_source_audit
            (source_id, action, detail_json, created_at) VALUES (?, ?, ?, ?)""",
            (source_id, "registered", json.dumps(record, sort_keys=True), now),
        )
    return record


def review_trusted_evidence_source(
    source_id: str,
    outcome: str,
    review_notes: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Record an operator review decision without claiming cryptographic assurance."""
    if outcome not in ALLOWED_REVIEW_OUTCOMES:
        raise ValueError("Unsupported review outcome.")
    notes = review_notes.strip() if isinstance(review_notes, str) else ""
    if len(notes) > 2000:
        raise ValueError("Review notes must be 2000 characters or fewer.")
    path = _database_path(db_path)
    now = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        row = connection.execute(
            "SELECT source_category, verification_method FROM trusted_evidence_sources "
            "WHERE source_id = ?",
            (source_id,),
        ).fetchone()
        if row is None:
            raise LookupError("Trusted evidence source was not found.")
        connection.execute(
            """UPDATE trusted_evidence_sources
            SET review_status = ?, review_notes = ?, reviewed_at = ?
            WHERE source_id = ?""",
            (outcome, notes, now, source_id),
        )
        connection.execute(
            """INSERT INTO trusted_evidence_source_audit
            (source_id, action, detail_json, created_at) VALUES (?, ?, ?, ?)""",
            (
                source_id,
                "reviewed",
                json.dumps(
                    {"outcome": outcome, "notes": notes, "method": row[1]},
                    sort_keys=True,
                ),
                now,
            ),
        )
    return {
        "source_id": source_id,
        "source_category": row[0],
        "verification_method": row[1],
        "review_status": outcome,
        "trusted_source": outcome == "operator_verified",
        "assurance": "operator_attestation_only",
        "identity_verified": False,
        "integrity_verified": False,
        "reviewed_at": now,
    }


def list_trusted_evidence_sources(
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """List registry metadata and compute current validity without exposing evidence."""
    path = _database_path(db_path)
    if not path.exists():
        return {"available": True, "count": 0, "sources": []}
    now = datetime.now(UTC)
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        rows = connection.execute(
            """SELECT source_id, source_category, description, verification_method,
            valid_from, valid_until, review_status, reviewed_at
            FROM trusted_evidence_sources ORDER BY source_id"""
        ).fetchall()
    sources = []
    for row in rows:
        start = _parse_timestamp(row[4], "valid_from")
        end = _parse_timestamp(row[5], "valid_until")
        expired = now < start or now >= end
        sources.append(
            {
                "source_id": row[0],
                "source_category": row[1],
                "description": row[2],
                "verification_method": row[3],
                "valid_from": row[4],
                "valid_until": row[5],
                "review_status": row[6],
                "reviewed_at": row[7],
                "validity_status": "not_currently_valid" if expired else "within_validity_window",
                "trusted_source": row[6] == "operator_verified" and not expired,
                "assurance": "operator_attestation_only",
                "identity_verified": False,
                "integrity_verified": False,
            }
        )
    return {"available": True, "count": len(sources), "sources": sources}
