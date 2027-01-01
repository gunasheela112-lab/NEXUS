"""Evidence-based alert generation for recorded network health checks."""

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from app.services.health_history import get_health_check_history

DEFAULT_LATENCY_THRESHOLD_MS = 500.0


def latency_threshold_ms() -> float:
    """Read a positive latency threshold, falling back safely on invalid input."""
    raw = os.getenv("NEXUS_ALERT_LATENCY_THRESHOLD_MS", str(DEFAULT_LATENCY_THRESHOLD_MS))
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_LATENCY_THRESHOLD_MS
    return value if value > 0 else DEFAULT_LATENCY_THRESHOLD_MS


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def evaluate_health_alerts(
    db_path: str | Path | None = None,
    threshold_ms: float | None = None,
) -> dict[str, object]:
    """Create deduplicated alerts from the two newest health-check batches."""
    history = get_health_check_history(limit=2, db_path=db_path)
    runs = history.get("runs", [])
    if not runs:
        return {"created": [], "count": 0}
    current = runs[0]
    previous_by_name = {
        check["name"]: check for check in runs[1]["checks"]
    } if len(runs) > 1 else {}
    threshold = threshold_ms if threshold_ms is not None else latency_threshold_ms()
    candidates: list[dict[str, Any]] = []

    for check in current["checks"]:
        name = check["name"]
        previous = previous_by_name.get(name)
        if check.get("reachable") is False and previous and previous.get("reachable") is True:
            candidates.append({
                "target": name,
                "alert_type": "connectivity_lost",
                "severity": "critical",
                "message": f"{name} changed from reachable to unreachable.",
                "evidence": {"previous_reachable": True, "current_reachable": False},
            })
        elif check.get("reachable") is True and previous and previous.get("reachable") is False:
            candidates.append({
                "target": name,
                "alert_type": "connectivity_recovered",
                "severity": "info",
                "message": f"{name} is reachable again.",
                "evidence": {"previous_reachable": False, "current_reachable": True},
            })
        latency = check.get("latency_ms")
        if (
            check.get("reachable") is True
            and isinstance(latency, (int, float))
            and latency > threshold
        ):
            candidates.append({
                "target": name,
                "alert_type": "high_latency",
                "severity": "warning",
                "message": f"{name} latency {latency:.2f} ms exceeded {threshold:.2f} ms.",
                "evidence": {"latency_ms": latency, "threshold_ms": threshold},
            })

    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    created: list[dict[str, object]] = []
    with sqlite3.connect(path) as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS health_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                health_run_id INTEGER NOT NULL,
                target TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(health_run_id, target, alert_type)
            )"""
        )
        for item in candidates:
            cursor = connection.execute(
                """INSERT OR IGNORE INTO health_alerts
                (health_run_id, target, alert_type, severity, message, evidence_json)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    current["id"],
                    item["target"],
                    item["alert_type"],
                    item["severity"],
                    item["message"],
                    json.dumps(item["evidence"], sort_keys=True),
                ),
            )
            if cursor.rowcount:
                created.append({"id": cursor.lastrowid, **item})
    return {"created": created, "count": len(created), "health_run_id": current["id"]}


def get_health_alerts(
    limit: int = 50,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """List recent health alerts with their supporting measurements."""
    path = _database_path(db_path)
    if not path.exists():
        return {"alerts": [], "count": 0}
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='health_alerts'"
        ).fetchone()
        if not exists:
            return {"alerts": [], "count": 0}
        rows = connection.execute(
            """SELECT id, health_run_id, target, alert_type, severity, message,
            evidence_json, created_at FROM health_alerts
            ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    alerts = []
    for row in rows:
        item = dict(row)
        item["evidence"] = json.loads(item.pop("evidence_json"))
        alerts.append(item)
    return {"alerts": alerts, "count": len(alerts)}
