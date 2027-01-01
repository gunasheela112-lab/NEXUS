"""Persistent history for read-only network health checks."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def record_health_check(
    checks: list[dict[str, object]],
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Store one timestamped batch of endpoint reachability measurements."""
    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS health_check_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                checks_json TEXT NOT NULL
            )"""
        )
        cursor = connection.execute(
            "INSERT INTO health_check_runs (timestamp, checks_json) VALUES (?, ?)",
            (timestamp, json.dumps(checks, sort_keys=True)),
        )
        run_id = cursor.lastrowid
    return {"id": run_id, "timestamp": timestamp, "checks": checks}


def get_health_check_history(
    limit: int = 20,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Return recent health-check batches and per-target trend summaries."""
    path = _database_path(db_path)
    if not path.exists():
        return {"available": False, "runs": [], "targets": []}
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='health_check_runs'"
        ).fetchone()
        if not exists:
            return {"available": False, "runs": [], "targets": []}
        rows = connection.execute(
            """SELECT id, timestamp, checks_json FROM health_check_runs
            ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    runs = [
        {
            "id": row["id"],
            "timestamp": row["timestamp"],
            "checks": json.loads(row["checks_json"]),
        }
        for row in rows
    ]
    target_map: dict[str, list[dict[str, object]]] = {}
    for run in runs:
        for check in run["checks"]:
            target_map.setdefault(check["name"], []).append(check)
    targets = []
    for name, samples in target_map.items():
        reachable = sum(sample["reachable"] is True for sample in samples)
        latencies = [
            sample["latency_ms"]
            for sample in samples
            if isinstance(sample.get("latency_ms"), (int, float))
        ]
        targets.append(
            {
                "name": name,
                "samples": len(samples),
                "reachable_samples": reachable,
                "availability_percent": round(reachable / len(samples) * 100, 1),
                "average_latency_ms": round(sum(latencies) / len(latencies), 2)
                if latencies
                else None,
                "latest_reachable": samples[0]["reachable"],
                "latest_latency_ms": samples[0].get("latency_ms"),
            }
        )
    return {"available": bool(runs), "runs": runs, "targets": targets, "count": len(runs)}
