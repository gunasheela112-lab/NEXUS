"""Persistent, conservative alerts derived from recorded health checks."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFAULT_FAILURE_THRESHOLD = 2
DEFAULT_LATENCY_THRESHOLD_MS = 250.0
DEFAULT_LATENCY_SAMPLES = 2


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _positive_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except ValueError:
        return default


def _latency_threshold() -> float:
    try:
        return max(1.0, float(os.getenv("NEXUS_ALERT_LATENCY_THRESHOLD_MS", "250")))
    except ValueError:
        return DEFAULT_LATENCY_THRESHOLD_MS


def _ensure_tables(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS active_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            opened_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(target, alert_type)
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS alert_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            event TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )"""
    )


def evaluate_health_alerts(
    checks: list[dict[str, Any]],
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Evaluate one health batch; open once and record recovery when conditions clear."""
    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    failure_required = _positive_int("NEXUS_ALERT_FAILURE_SAMPLES", DEFAULT_FAILURE_THRESHOLD)
    latency_required = _positive_int(
        "NEXUS_ALERT_LATENCY_SAMPLES", DEFAULT_LATENCY_SAMPLES
    )
    latency_limit = _latency_threshold()
    timestamp = datetime.now(UTC).isoformat()
    opened: list[dict[str, object]] = []
    recovered: list[dict[str, object]] = []

    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        _ensure_tables(connection)
        for check in checks:
            target = str(check.get("name") or check.get("host") or "Unknown target")
            rows = connection.execute(
                """SELECT checks_json FROM health_check_runs
                ORDER BY id DESC LIMIT ?""",
                (max(failure_required, latency_required),),
            ).fetchall()
            samples = []
            for row in rows:
                batch = json.loads(row["checks_json"])
                match = next((item for item in batch if item.get("name") == target), None)
                if match is None:
                    break
                samples.append(match)

            conditions: dict[str, tuple[str, str, list[dict[str, Any]]]] = {}
            if len(samples) >= failure_required and all(
                sample.get("reachable") is False for sample in samples[:failure_required]
            ):
                evidence = samples[:failure_required]
                conditions["connectivity_loss"] = (
                    "critical",
                    f"{target} has been unreachable for {failure_required} consecutive checks.",
                    evidence,
                )
            latency_samples = samples[:latency_required]
            if (
                len(latency_samples) >= latency_required
                and all(sample.get("reachable") is True for sample in latency_samples)
                and all(
                    isinstance(sample.get("latency_ms"), (int, float))
                    and sample["latency_ms"] >= latency_limit
                    for sample in latency_samples
                )
            ):
                conditions["high_latency"] = (
                    "warning",
                    f"{target} latency has exceeded {latency_limit:g} ms for "
                    f"{latency_required} consecutive checks.",
                    latency_samples,
                )

            existing = connection.execute(
                "SELECT * FROM active_alerts WHERE target = ?", (target,)
            ).fetchall()
            for alert_type, (severity, message, evidence) in conditions.items():
                encoded = json.dumps(evidence, sort_keys=True)
                active = next(
                    (row for row in existing if row["alert_type"] == alert_type), None
                )
                if active:
                    connection.execute(
                        "UPDATE active_alerts SET updated_at=?, evidence_json=? WHERE id=?",
                        (timestamp, encoded, active["id"]),
                    )
                else:
                    connection.execute(
                        """INSERT INTO active_alerts
                        (target, alert_type, severity, message, evidence_json, opened_at,
                         updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (target, alert_type, severity, message, encoded, timestamp, timestamp),
                    )
                    connection.execute(
                        """INSERT INTO alert_events
                        (target, alert_type, event, severity, message, evidence_json, timestamp)
                        VALUES (?, ?, 'triggered', ?, ?, ?, ?)""",
                        (target, alert_type, severity, message, encoded, timestamp),
                    )
                    opened.append(
                        {"target": target, "type": alert_type,
                         "severity": severity, "message": message}
                    )

            for active in existing:
                if active["alert_type"] not in conditions:
                    connection.execute(
                        "DELETE FROM active_alerts WHERE id=?", (active["id"],)
                    )
                    message = (
                        f"{target} {active['alert_type'].replace('_', ' ')} condition has cleared."
                    )
                    connection.execute(
                        """INSERT INTO alert_events
                        (target, alert_type, event, severity, message, evidence_json, timestamp)
                        VALUES (?, ?, 'recovered', 'info', ?, '[]', ?)""",
                        (target, active["alert_type"], message, timestamp),
                    )
                    recovered.append(
                        {"target": target, "type": active["alert_type"], "message": message}
                    )

    return {"opened": opened, "recovered": recovered}


def get_alert_history(
    limit: int = 50,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Return currently active alerts and the most recent alert lifecycle events."""
    path = _database_path(db_path)
    if not path.exists():
        return {"active": [], "events": [], "active_count": 0, "event_count": 0}
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name IN ('active_alerts', 'alert_events')"
        ).fetchall()
        if len(tables) != 2:
            return {"active": [], "events": [], "active_count": 0, "event_count": 0}
        active_rows = connection.execute(
            "SELECT * FROM active_alerts ORDER BY opened_at DESC"
        ).fetchall()
        event_rows = connection.execute(
            "SELECT * FROM alert_events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()

    def decode(row: sqlite3.Row) -> dict[str, object]:
        item = dict(row)
        item["evidence"] = json.loads(item.pop("evidence_json"))
        return item

    active = [decode(row) for row in active_rows]
    events = [decode(row) for row in event_rows]
    return {
        "active": active,
        "events": events,
        "active_count": len(active),
        "event_count": len(events),
    }
