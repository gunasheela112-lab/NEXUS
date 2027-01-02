"""Opt-in local history for passive network-integrity assessments."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.network_integrity import analyse_network_integrity


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def record_network_integrity_assessment(
    observations: list[dict[str, Any]],
    expected_gateway: str | None = None,
    trusted_dhcp_servers: list[str] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Analyse supplied metadata and explicitly save the resulting assessment locally."""
    assessment = analyse_network_integrity(
        observations,
        expected_gateway=expected_gateway,
        trusted_dhcp_servers=trusted_dhcp_servers,
    )
    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS network_integrity_assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                finding_count INTEGER NOT NULL,
                assessment_json TEXT NOT NULL
            )
            """
        )
        cursor = connection.execute(
            """
            INSERT INTO network_integrity_assessments
            (timestamp, finding_count, assessment_json)
            VALUES (?, ?, ?)
            """,
            (
                timestamp,
                assessment["finding_count"],
                json.dumps(assessment, sort_keys=True),
            ),
        )
    return {
        "assessment_id": cursor.lastrowid,
        "timestamp": timestamp,
        "assessment": assessment,
        "storage": "local_sqlite_opt_in",
    }


def get_network_integrity_history(
    limit: int = 20,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Return recent explicitly saved integrity assessments."""
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100.")
    path = _database_path(db_path)
    if not path.exists():
        return {"available": False, "assessments": [], "count": 0}
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        table = connection.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name = 'network_integrity_assessments'
            """
        ).fetchone()
        if table is None:
            return {"available": False, "assessments": [], "count": 0}
        rows = connection.execute(
            """
            SELECT id, timestamp, finding_count, assessment_json
            FROM network_integrity_assessments
            ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    assessments = [
        {
            "assessment_id": row["id"],
            "timestamp": row["timestamp"],
            "finding_count": row["finding_count"],
            "assessment": json.loads(row["assessment_json"]),
        }
        for row in rows
    ]
    return {"available": True, "assessments": assessments, "count": len(assessments)}
