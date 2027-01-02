"""Opt-in local history for gateway and DNS infrastructure assessments."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _state(report: dict[str, Any]) -> dict[str, Any]:
    context = report.get("gateway_configuration", {})
    health = report.get("gateway_and_dns_health", {})
    gateway = health.get("gateway") or {}
    dns_results = health.get("dns_servers", [])
    return {
        "gateway": {
            "address": context.get("default_gateway"),
            "reachable": gateway.get("reachable"),
        },
        "dns_servers": sorted(
            [
                {"address": item.get("server"), "resolves": item.get("resolves")}
                for item in dns_results
            ],
            key=lambda item: str(item["address"]),
        ),
    }


def _changes(previous: dict[str, Any], current: dict[str, Any]) -> list[dict[str, Any]]:
    changes = []
    old_gateway, new_gateway = previous["gateway"], current["gateway"]
    if old_gateway["address"] != new_gateway["address"]:
        changes.append({
            "type": "gateway_address_changed",
            "previous": old_gateway["address"],
            "current": new_gateway["address"],
        })
    if old_gateway["reachable"] != new_gateway["reachable"]:
        changes.append({
            "type": "gateway_reachability_changed",
            "previous": old_gateway["reachable"],
            "current": new_gateway["reachable"],
        })
    old_dns = {item["address"]: item["resolves"] for item in previous["dns_servers"]}
    new_dns = {item["address"]: item["resolves"] for item in current["dns_servers"]}
    if set(old_dns) != set(new_dns):
        changes.append({
            "type": "dns_server_configuration_changed",
            "previous": sorted(old_dns),
            "current": sorted(new_dns),
        })
    for address in sorted(set(old_dns) & set(new_dns)):
        if old_dns[address] != new_dns[address]:
            changes.append({
                "type": "dns_server_reachability_changed",
                "server": address,
                "previous": old_dns[address],
                "current": new_dns[address],
            })
    return changes


def record_infrastructure_assessment(
    report: dict[str, Any],
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist a compact gateway/DNS snapshot and compare it with the prior snapshot."""
    if not isinstance(report, dict):
        raise ValueError("Infrastructure assessment must be an object.")
    state = _state(report)
    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS infrastructure_assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                state_json TEXT NOT NULL,
                changes_json TEXT NOT NULL
            )"""
        )
        row = connection.execute(
            "SELECT state_json FROM infrastructure_assessments ORDER BY id DESC LIMIT 1"
        ).fetchone()
        previous = json.loads(row[0]) if row else None
        changes = _changes(previous, state) if previous else []
        cursor = connection.execute(
            """INSERT INTO infrastructure_assessments
            (timestamp, state_json, changes_json) VALUES (?, ?, ?)""",
            (timestamp, json.dumps(state, sort_keys=True), json.dumps(changes, sort_keys=True)),
        )
    return {
        "id": cursor.lastrowid,
        "timestamp": timestamp,
        "state": state,
        "changes": changes,
        "change_count": len(changes),
        "comparison_available": previous is not None,
    }


def get_infrastructure_assessment_history(
    limit: int = 20,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Return recent saved infrastructure snapshots and their change records."""
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100.")
    path = _database_path(db_path)
    if not path.exists():
        return {"available": False, "assessments": [], "count": 0}
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='infrastructure_assessments'"
        ).fetchone()
        if not exists:
            return {"available": False, "assessments": [], "count": 0}
        rows = connection.execute(
            """SELECT id, timestamp, state_json, changes_json
            FROM infrastructure_assessments ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    assessments = [
        {
            "id": row["id"],
            "timestamp": row["timestamp"],
            "state": json.loads(row["state_json"]),
            "changes": json.loads(row["changes_json"]),
            "change_count": len(json.loads(row["changes_json"])),
        }
        for row in rows
    ]
    return {"available": bool(assessments), "assessments": assessments, "count": len(assessments)}
