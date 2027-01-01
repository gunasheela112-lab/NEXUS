"""SQLite-backed history for network monitoring snapshots."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path


def _database_path(db_path: str | Path | None = None) -> Path:
    """Resolve the database path, defaulting to the local NEXUS data directory."""
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def save_network_snapshot(
    interfaces: list[dict[str, object]],
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Persist one timestamped snapshot of the current network interfaces."""
    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).isoformat()
    payload = json.dumps(interfaces)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS network_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                interfaces_json TEXT NOT NULL
            )
            """
        )
        cursor = connection.execute(
            "INSERT INTO network_snapshots (timestamp, interfaces_json) VALUES (?, ?)",
            (timestamp, payload),
        )
        snapshot_id = cursor.lastrowid

    return {"id": snapshot_id, "timestamp": timestamp, "interfaces": interfaces}


def get_network_snapshots(
    limit: int = 20,
    db_path: str | Path | None = None,
) -> list[dict[str, object]]:
    """Return the most recent network snapshots, newest first."""
    path = _database_path(db_path)
    if not path.exists():
        return []

    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT id, timestamp, interfaces_json
            FROM network_snapshots
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [
        {
            "id": row["id"],
            "timestamp": row["timestamp"],
            "interfaces": json.loads(row["interfaces_json"]),
        }
        for row in rows
    ]
