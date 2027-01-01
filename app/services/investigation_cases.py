"""Persistent investigation case records backed by SQLite."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def create_investigation_case(
    title: str,
    notes: str = "",
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Save a point-in-time copy of the latest investigation report as an open case."""
    from app.services.investigation_report import build_investigation_report

    current = build_investigation_report(db_path)
    if not current.get("available") or not current.get("report"):
        raise ValueError("Complete an authorised LAN discovery scan before creating a case.")

    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    created_at = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS investigation_cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                notes TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                report_json TEXT NOT NULL
            )"""
        )
        cursor = connection.execute(
            """INSERT INTO investigation_cases
            (title, notes, status, created_at, updated_at, report_json)
            VALUES (?, ?, 'open', ?, ?, ?)""",
            (title.strip(), notes.strip(), created_at, created_at,
             json.dumps(current["report"], sort_keys=True)),
        )
        case_id = cursor.lastrowid
    return {
        "id": case_id,
        "title": title.strip(),
        "notes": notes.strip(),
        "status": "open",
        "created_at": created_at,
        "updated_at": created_at,
        "scan_id": current["report"]["scan"]["scan_id"],
    }


def list_investigation_cases(db_path: str | Path | None = None) -> dict[str, object]:
    """Return saved cases, newest first, with their captured report evidence."""
    path = _database_path(db_path)
    if not path.exists():
        return {"cases": [], "count": 0}
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='investigation_cases'"
        ).fetchone()
        if not exists:
            return {"cases": [], "count": 0}
        rows = connection.execute(
            """SELECT id, title, notes, status, created_at, updated_at, report_json
            FROM investigation_cases ORDER BY id DESC LIMIT 100"""
        ).fetchall()
    cases = []
    for row in rows:
        item = dict(row)
        item["report"] = json.loads(item.pop("report_json"))
        cases.append(item)
    return {"cases": cases, "count": len(cases)}


def update_investigation_case_status(
    case_id: int,
    status: str,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Change a case to open, acknowledged, or resolved."""
    if status not in {"open", "acknowledged", "resolved"}:
        raise ValueError("Status must be open, acknowledged, or resolved.")
    path = _database_path(db_path)
    if not path.exists():
        raise LookupError("Investigation case was not found.")
    updated_at = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        cursor = connection.execute(
            "UPDATE investigation_cases SET status = ?, updated_at = ? WHERE id = ?",
            (status, updated_at, case_id),
        )
        if cursor.rowcount == 0:
            raise LookupError("Investigation case was not found.")
        row = connection.execute(
            "SELECT id, title, status, updated_at FROM investigation_cases WHERE id = ?",
            (case_id,),
        ).fetchone()
    return {"id": row[0], "title": row[1], "status": row[2], "updated_at": row[3]}
