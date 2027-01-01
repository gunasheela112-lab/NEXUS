"""Append-only investigation activity records for NEXUS cases."""

import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path


def _path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _ensure(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS investigation_case_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            activity_type TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(case_id) REFERENCES investigation_cases(id)
        )"""
    )


def record_case_activity(
    case_id: int,
    activity_type: str,
    detail: str,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Append a note or workflow transition to an existing case."""
    cleaned = detail.strip()
    if not cleaned:
        raise ValueError("Activity detail cannot be empty.")
    if len(cleaned) > 2000:
        raise ValueError("Activity detail must be 2000 characters or fewer.")
    path = _path(db_path)
    if not path.exists():
        raise LookupError("Investigation case was not found.")
    created_at = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        exists = connection.execute(
            "SELECT 1 FROM investigation_cases WHERE id = ?", (case_id,)
        ).fetchone()
        if not exists:
            raise LookupError("Investigation case was not found.")
        _ensure(connection)
        cursor = connection.execute(
            """INSERT INTO investigation_case_activity
            (case_id, activity_type, detail, created_at) VALUES (?, ?, ?, ?)""",
            (case_id, activity_type, cleaned, created_at),
        )
    return {
        "id": cursor.lastrowid,
        "case_id": case_id,
        "activity_type": activity_type,
        "detail": cleaned,
        "created_at": created_at,
    }


def get_case_activity(
    case_id: int, db_path: str | Path | None = None
) -> dict[str, object]:
    """Return the chronological activity history for an existing case."""
    path = _path(db_path)
    if not path.exists():
        raise LookupError("Investigation case was not found.")
    with sqlite3.connect(path) as connection:
        exists = connection.execute(
            "SELECT 1 FROM investigation_cases WHERE id = ?", (case_id,)
        ).fetchone()
        if not exists:
            raise LookupError("Investigation case was not found.")
        _ensure(connection)
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT id, case_id, activity_type, detail, created_at
            FROM investigation_case_activity WHERE case_id = ? ORDER BY id ASC""",
            (case_id,),
        ).fetchall()
    return {"case_id": case_id, "count": len(rows), "activities": [dict(row) for row in rows]}
