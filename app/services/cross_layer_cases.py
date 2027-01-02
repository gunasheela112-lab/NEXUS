"""Persistent case management for unified cross-layer investigations."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _ensure(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS cross_layer_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            notes TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            snapshot_json TEXT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS cross_layer_case_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            activity_type TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(case_id) REFERENCES cross_layer_cases(id)
        )"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS cross_layer_activity_no_update
        BEFORE UPDATE ON cross_layer_case_activity
        BEGIN SELECT RAISE(ABORT, 'Cross-layer case activity is append-only.'); END"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS cross_layer_activity_no_delete
        BEFORE DELETE ON cross_layer_case_activity
        BEGIN SELECT RAISE(ABORT, 'Cross-layer case activity is append-only.'); END"""
    )


def create_cross_layer_case(
    title: str,
    snapshot: dict[str, Any],
    notes: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Save an immutable investigation snapshot with an initial activity record."""
    cleaned_title = title.strip()
    cleaned_notes = notes.strip()
    if not cleaned_title or len(cleaned_title) > 120:
        raise ValueError("Title must contain 1 to 120 characters.")
    if len(cleaned_notes) > 2000:
        raise ValueError("Notes must be 2000 characters or fewer.")
    if not snapshot.get("available"):
        raise ValueError("Cross-layer evidence is required before creating a case.")
    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        cursor = connection.execute(
            """INSERT INTO cross_layer_cases
            (title, notes, status, created_at, updated_at, snapshot_json)
            VALUES (?, ?, 'open', ?, ?, ?)""",
            (cleaned_title, cleaned_notes, now, now, json.dumps(snapshot, sort_keys=True)),
        )
        case_id = cursor.lastrowid
        connection.execute(
            """INSERT INTO cross_layer_case_activity
            (case_id, activity_type, detail, created_at)
            VALUES (?, 'case_created', ?, ?)""",
            (case_id, "Captured unified cross-layer evidence snapshot.", now),
        )
    return {
        "id": case_id,
        "title": cleaned_title,
        "notes": cleaned_notes,
        "status": "open",
        "created_at": now,
        "updated_at": now,
        "evidence_count": snapshot.get("evidence_count", 0),
        "correlation_count": snapshot.get("correlation_count", 0),
    }


def list_cross_layer_cases(db_path: str | Path | None = None) -> dict[str, Any]:
    """List recent cases without returning potentially sensitive snapshot details."""
    path = _database_path(db_path)
    if not path.exists():
        return {"cases": [], "count": 0}
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT id, title, notes, status, created_at, updated_at
            FROM cross_layer_cases ORDER BY id DESC LIMIT 100"""
        ).fetchall()
    return {"cases": [dict(row) for row in rows], "count": len(rows)}


def get_cross_layer_case_report(
    case_id: int,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Return the saved evidence snapshot and current case workflow status."""
    path = _database_path(db_path)
    if not path.exists():
        raise LookupError("Cross-layer investigation case was not found.")
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """SELECT id, title, notes, status, created_at, updated_at, snapshot_json
            FROM cross_layer_cases WHERE id = ?""",
            (case_id,),
        ).fetchone()
    if row is None:
        raise LookupError("Cross-layer investigation case was not found.")
    case = dict(row)
    snapshot = json.loads(case.pop("snapshot_json"))
    return {
        "available": True,
        "report_type": "cross_layer_investigation_case",
        "case": case,
        "snapshot": snapshot,
        "limitations": [
            "This is a point-in-time snapshot; it does not refresh underlying observations.",
            "IP correlation is an investigation lead, not proof of common cause or compromise.",
            "Analyst notes and workflow status are not independently verified.",
            "Saved evidence may contain real local network identifiers; keep the database private.",
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }


def update_cross_layer_case_status(
    case_id: int,
    status: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Change case workflow status after an explicit analyst decision."""
    if status not in {"open", "acknowledged", "resolved"}:
        raise ValueError("Status must be open, acknowledged, or resolved.")
    path = _database_path(db_path)
    if not path.exists():
        raise LookupError("Cross-layer investigation case was not found.")
    now = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        exists = connection.execute(
            "SELECT 1 FROM cross_layer_cases WHERE id = ?", (case_id,)
        ).fetchone()
        if exists is None:
            raise LookupError("Cross-layer investigation case was not found.")
        connection.execute(
            "UPDATE cross_layer_cases SET status = ?, updated_at = ? WHERE id = ?",
            (status, now, case_id),
        )
        connection.execute(
            """INSERT INTO cross_layer_case_activity
            (case_id, activity_type, detail, created_at)
            VALUES (?, 'status_changed', ?, ?)""",
            (case_id, f"Case status set to {status}.", now),
        )
    return {"id": case_id, "status": status, "updated_at": now}


def record_cross_layer_case_activity(
    case_id: int,
    detail: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append an analyst note to the cross-layer case timeline."""
    cleaned = detail.strip()
    if not cleaned or len(cleaned) > 2000:
        raise ValueError("Activity detail must contain 1 to 2000 characters.")
    path = _database_path(db_path)
    if not path.exists():
        raise LookupError("Cross-layer investigation case was not found.")
    now = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        exists = connection.execute(
            "SELECT 1 FROM cross_layer_cases WHERE id = ?", (case_id,)
        ).fetchone()
        if exists is None:
            raise LookupError("Cross-layer investigation case was not found.")
        cursor = connection.execute(
            """INSERT INTO cross_layer_case_activity
            (case_id, activity_type, detail, created_at)
            VALUES (?, 'analyst_note', ?, ?)""",
            (case_id, cleaned, now),
        )
    return {
        "id": cursor.lastrowid,
        "case_id": case_id,
        "detail": cleaned,
        "created_at": now,
    }


def get_cross_layer_case_activity(
    case_id: int,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Return the append-only activity timeline for one case."""
    path = _database_path(db_path)
    if not path.exists():
        raise LookupError("Cross-layer investigation case was not found.")
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        exists = connection.execute(
            "SELECT 1 FROM cross_layer_cases WHERE id = ?", (case_id,)
        ).fetchone()
        if exists is None:
            raise LookupError("Cross-layer investigation case was not found.")
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT id, case_id, activity_type, detail, created_at
            FROM cross_layer_case_activity WHERE case_id = ? ORDER BY id""",
            (case_id,),
        ).fetchall()
    return {
        "case_id": case_id,
        "count": len(rows),
        "activities": [dict(row) for row in rows],
    }
