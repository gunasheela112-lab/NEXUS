"""Persistent DNS investigation cases with captured evidence and append-only activity."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.dns_intelligence_correlation import correlate_dns_intelligence
from app.services.dns_investigation import build_dns_investigation_recommendations


def _path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _ensure(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS dns_investigation_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            notes TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            recommendations_json TEXT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS dns_investigation_case_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            activity_type TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(case_id) REFERENCES dns_investigation_cases(id)
        )"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS dns_case_activity_no_update
        BEFORE UPDATE ON dns_investigation_case_activity
        BEGIN SELECT RAISE(ABORT, 'DNS case activity is append-only.'); END"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS dns_case_activity_no_delete
        BEFORE DELETE ON dns_investigation_case_activity
        BEGIN SELECT RAISE(ABORT, 'DNS case activity is append-only.'); END"""
    )


def create_dns_investigation_case(
    title: str,
    notes: str = "",
    limit: int = 500,
    window_seconds: int = 3600,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Capture current DNS correlation and recommendations as a case snapshot."""
    cleaned_title = title.strip()
    cleaned_notes = notes.strip()
    if not cleaned_title or len(cleaned_title) > 120:
        raise ValueError("Title must contain 1 to 120 characters.")
    if len(cleaned_notes) > 2000:
        raise ValueError("Notes must be 2000 characters or fewer.")
    evidence = correlate_dns_intelligence(limit, window_seconds, db_path)
    if not evidence["events_analysed"]:
        raise ValueError("Imported DNS observations are required before creating a case.")
    recommendations = build_dns_investigation_recommendations(
        limit, window_seconds, db_path
    )
    path = _path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        cursor = connection.execute(
            """INSERT INTO dns_investigation_cases
            (title, notes, status, created_at, updated_at, evidence_json, recommendations_json)
            VALUES (?, ?, 'open', ?, ?, ?, ?)""",
            (
                cleaned_title,
                cleaned_notes,
                now,
                now,
                json.dumps(evidence, sort_keys=True),
                json.dumps(recommendations, sort_keys=True),
            ),
        )
        case_id = cursor.lastrowid
        connection.execute(
            """INSERT INTO dns_investigation_case_activity
            (case_id, activity_type, detail, created_at) VALUES (?, ?, ?, ?)""",
            (case_id, "case_created", "Captured DNS evidence and investigation guidance.", now),
        )
    return {
        "id": case_id,
        "title": cleaned_title,
        "notes": cleaned_notes,
        "status": "open",
        "created_at": now,
        "updated_at": now,
        "events_analysed": evidence["events_analysed"],
        "recommendation_count": recommendations["recommendation_count"],
    }


def list_dns_investigation_cases(db_path: str | Path | None = None) -> dict[str, Any]:
    """Return saved DNS case snapshots, newest first."""
    path = _path(db_path)
    if not path.exists():
        return {"cases": [], "count": 0}
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT id, title, notes, status, created_at, updated_at,
            evidence_json, recommendations_json
            FROM dns_investigation_cases ORDER BY id DESC LIMIT 100"""
        ).fetchall()
    cases = []
    for row in rows:
        item = dict(row)
        item["evidence"] = json.loads(item.pop("evidence_json"))
        item["recommendations"] = json.loads(item.pop("recommendations_json"))
        cases.append(item)
    return {"cases": cases, "count": len(cases)}


def update_dns_investigation_case_status(
    case_id: int,
    status: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Update the explicit workflow status of a saved DNS case."""
    if status not in {"open", "acknowledged", "resolved"}:
        raise ValueError("Status must be open, acknowledged, or resolved.")
    path = _path(db_path)
    if not path.exists():
        raise LookupError("DNS investigation case was not found.")
    now = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        cursor = connection.execute(
            "UPDATE dns_investigation_cases SET status = ?, updated_at = ? WHERE id = ?",
            (status, now, case_id),
        )
        if cursor.rowcount == 0:
            raise LookupError("DNS investigation case was not found.")
        connection.execute(
            """INSERT INTO dns_investigation_case_activity
            (case_id, activity_type, detail, created_at) VALUES (?, ?, ?, ?)""",
            (case_id, "status_changed", f"Case status set to {status}.", now),
        )
    return {"id": case_id, "status": status, "updated_at": now}


def record_dns_case_activity(
    case_id: int,
    detail: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append an analyst note to the DNS case timeline."""
    cleaned = detail.strip()
    if not cleaned or len(cleaned) > 2000:
        raise ValueError("Activity detail must contain 1 to 2000 characters.")
    path = _path(db_path)
    if not path.exists():
        raise LookupError("DNS investigation case was not found.")
    now = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        exists = connection.execute(
            "SELECT 1 FROM dns_investigation_cases WHERE id = ?", (case_id,)
        ).fetchone()
        if not exists:
            raise LookupError("DNS investigation case was not found.")
        cursor = connection.execute(
            """INSERT INTO dns_investigation_case_activity
            (case_id, activity_type, detail, created_at) VALUES (?, 'analyst_note', ?, ?)""",
            (case_id, cleaned, now),
        )
    return {"id": cursor.lastrowid, "case_id": case_id, "detail": cleaned, "created_at": now}


def get_dns_case_activity(
    case_id: int,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Return append-only DNS case activity in chronological order."""
    path = _path(db_path)
    if not path.exists():
        raise LookupError("DNS investigation case was not found.")
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        exists = connection.execute(
            "SELECT 1 FROM dns_investigation_cases WHERE id = ?", (case_id,)
        ).fetchone()
        if not exists:
            raise LookupError("DNS investigation case was not found.")
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT id, case_id, activity_type, detail, created_at
            FROM dns_investigation_case_activity WHERE case_id = ? ORDER BY id""",
            (case_id,),
        ).fetchall()
    return {"case_id": case_id, "count": len(rows), "activities": [dict(row) for row in rows]}
