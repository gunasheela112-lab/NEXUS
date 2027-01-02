"""Resolve evidence against the operator-managed source registry."""

import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.trusted_evidence_sources import _ensure, _parse_timestamp


def match_evidence_to_trusted_source(
    source_category: object,
    source_id: object,
    db_path: str | Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Match an explicit source reference; never infer identity from category alone."""
    if not isinstance(source_category, str) or not source_category:
        return {
            "registry_match": False,
            "trust_status": "source_category_missing",
            "trusted_source": False,
            "identity_verified": False,
            "integrity_verified": False,
            "assurance": "none",
        }
    if not isinstance(source_id, str) or not source_id.strip():
        return {
            "registry_match": False,
            "trust_status": "source_identity_not_provided",
            "trusted_source": False,
            "identity_verified": False,
            "integrity_verified": False,
            "assurance": "none",
        }

    path = Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))
    if not path.exists():
        return {
            "registry_match": False,
            "trust_status": "registry_unavailable",
            "trusted_source": False,
            "identity_verified": False,
            "integrity_verified": False,
            "assurance": "none",
        }

    with sqlite3.connect(path) as connection:
        _ensure(connection)
        row = connection.execute(
            """SELECT source_category, valid_from, valid_until, review_status
            FROM trusted_evidence_sources WHERE source_id = ?""",
            (source_id.strip(),),
        ).fetchone()

    if row is None:
        status = "source_not_registered"
        trusted = False
    elif row[0] != source_category:
        status = "source_category_mismatch"
        trusted = False
    else:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        start = _parse_timestamp(row[1], "valid_from")
        end = _parse_timestamp(row[2], "valid_until")
        if current < start or current >= end:
            status = "source_outside_validity_window"
            trusted = False
        elif row[3] != "operator_verified":
            status = f"source_{row[3]}"
            trusted = False
        else:
            status = "operator_attested_match"
            trusted = True

    return {
        "registry_match": row is not None,
        "trust_status": status,
        "trusted_source": trusted,
        "identity_verified": False,
        "integrity_verified": False,
        "assurance": "operator_attestation_only" if trusted else "none",
    }
