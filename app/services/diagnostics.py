"""Explainable, read-only diagnostic recommendations and outcome history."""

# ruff: noqa: E501

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.alerts import get_alert_history
from app.services.correlation import build_correlation_analysis

DIAGNOSTICS: dict[str, dict[str, Any]] = {
    "connectivity_loss": {
        "title": "Investigate connectivity loss",
        "priority": "critical",
        "purpose": "Determine whether the target is unreachable because of a local link, gateway, routing, DNS, or target-side issue.",
        "steps": [
            "Check whether the relevant network interface is up and has the expected IP address.",
            "Check the configured default gateway and test reachability to that gateway.",
            "Test the target by IP address; compare with a DNS-name test if a hostname is involved.",
            "Review recent route, firewall, and maintenance changes with the network owner.",
        ],
        "expected": "Identify the first network hop or name-resolution stage where reachability fails.",
        "safety": "Read-only checks only. Do not change routes, firewall rules, or device configuration without approval.",
    },
    "high_latency": {
        "title": "Investigate elevated latency",
        "priority": "high",
        "purpose": "Separate local congestion, gateway delay, path delay, and target-side response delay.",
        "steps": [
            "Repeat a small number of latency measurements at consistent intervals.",
            "Measure the default gateway and target separately to locate where delay begins.",
            "Compare interface traffic counters and error/discard counters where available.",
            "Check whether other users or services observe the same delay and note the time window.",
        ],
        "expected": "Establish whether delay is local, begins at the gateway/path, or is isolated to the target.",
        "safety": "Use low-rate diagnostic checks; avoid aggressive scans or high-volume traffic tests.",
    },
    "newly_observed_host": {
        "title": "Verify newly observed host",
        "priority": "normal",
        "purpose": "Confirm whether the newly responsive host is expected and correctly inventoried.",
        "steps": [
            "Confirm the IP address and subnet with the authorised network inventory owner.",
            "Check approved DHCP, asset inventory, or switch records for an owner and device name.",
            "Confirm whether the host's appearance matches an approved installation or maintenance window.",
        ],
        "expected": "Classify the host as expected, unknown pending ownership, or incorrectly inventoried.",
        "safety": "Do not attempt login, exploitation, or unauthorised device identification.",
    },
    "new_remote_or_file_service_response": {
        "title": "Review newly responding service",
        "priority": "high",
        "purpose": "Verify whether a newly observed remote-administration or file-sharing service is required and appropriately restricted.",
        "steps": [
            "Confirm the service and its business owner using approved asset-management records.",
            "Ask the owner to verify the service is intended and maintained.",
            "Review approved firewall and access-control policy for the service.",
            "Document whether the exposure is expected and who approved it.",
        ],
        "expected": "Establish ownership, business need, and whether access restrictions match policy.",
        "safety": "A TCP response does not prove a vulnerability. Do not log in, enumerate credentials, or exploit the service.",
    },
    "correlated_signals": {
        "title": "Validate correlated observations",
        "priority": "normal",
        "purpose": "Check whether multiple independent observations for the same identifier share a legitimate operational explanation.",
        "steps": [
            "Confirm that the identifier refers to the same device or endpoint in each source.",
            "Compare observation timestamps and the monitoring windows.",
            "Check approved change records, maintenance, and expected network activity.",
            "Record which observations are explained and which still need investigation.",
        ],
        "expected": "Document whether the signals have a common operational explanation or remain unresolved.",
        "safety": "Correlation is a review lead, not proof of a shared cause or an attack.",
    },
}


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _ensure_table(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS diagnostic_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            diagnostic_key TEXT NOT NULL,
            entity TEXT NOT NULL,
            outcome TEXT NOT NULL,
            notes TEXT NOT NULL,
            evidence_before_json TEXT NOT NULL,
            recorded_at TEXT NOT NULL
        )"""
    )


def build_diagnostic_recommendations(
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Turn current active alerts and correlations into a deduplicated diagnostic plan."""
    correlation = build_correlation_analysis(db_path)
    alert_history = get_alert_history(db_path=db_path)
    recommendations: dict[str, dict[str, Any]] = {}

    def add_recommendation(
        diagnostic_type: str,
        entity: str,
        evidence: list[dict[str, Any]],
    ) -> None:
        definition = DIAGNOSTICS[diagnostic_type]
        key = f"{diagnostic_type}:{entity}"
        if key not in recommendations:
            recommendations[key] = {
                "diagnostic_key": key,
                "diagnostic_type": diagnostic_type,
                "entity": entity,
                **definition,
                "evidence": [],
            }
        recommendations[key]["evidence"].extend(evidence)

    for alert in alert_history.get("active", []):
        alert_type = alert.get("alert_type")
        if alert_type in {"connectivity_loss", "high_latency"}:
            add_recommendation(
                str(alert_type),
                str(alert.get("target", "unknown target")),
                [
                    {
                        "source": "health_alert",
                        "severity": alert.get("severity", "warning"),
                        "message": alert.get("message", "Active health alert."),
                        "timestamp": alert.get("updated_at"),
                    }
                ],
            )

    for item in correlation.get("correlations", []):
        entity = str(item["entity"])
        evidence = item.get("evidence", [])
        signals = {str(entry.get("signal", "")) for entry in evidence}
        if "newly_observed_host" in signals:
            add_recommendation("newly_observed_host", entity, evidence)
        if "new_remote_or_file_service_response" in signals:
            add_recommendation("new_remote_or_file_service_response", entity, evidence)
        if len(item.get("sources", [])) >= 2:
            add_recommendation("correlated_signals", entity, evidence)

    plan = sorted(
        recommendations.values(),
        key=lambda item: (
            {"critical": 0, "high": 1, "normal": 2}.get(item["priority"], 3),
            item["entity"],
            item["diagnostic_type"],
        ),
    )
    return {
        "available": bool(plan),
        "count": len(plan),
        "recommendations": plan,
        "sources": {
            "active_alerts": alert_history.get("active_count", 0),
            "correlations": correlation.get("count", 0),
        },
        "execution_mode": "manual_read_only_guidance",
        "limitations": [
            "Recommendations are generated from recorded observations; they do not execute tests.",
            "A recommendation is not a diagnosis and does not confirm an attack or fault.",
            "Record results only after performing checks you are authorised to perform.",
            "Re-run the plan after checks to review whether the underlying alert or evidence changed.",
        ],
    }


def record_diagnostic_outcome(
    diagnostic_key: str,
    entity: str,
    outcome: str,
    notes: str = "",
    evidence_before: list[dict[str, Any]] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Persist a user's manually observed diagnostic result and its evidence snapshot."""
    allowed = {"issue_confirmed", "not_reproduced", "resolved", "inconclusive"}
    if outcome not in allowed:
        raise ValueError(f"Outcome must be one of: {', '.join(sorted(allowed))}.")
    if not diagnostic_key.strip() or not entity.strip():
        raise ValueError("Diagnostic key and entity are required.")
    if len(notes) > 2000:
        raise ValueError("Notes must be 2000 characters or fewer.")

    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    recorded_at = datetime.now(UTC).isoformat()
    snapshot = json.dumps(evidence_before or [], sort_keys=True)
    with sqlite3.connect(path) as connection:
        _ensure_table(connection)
        cursor = connection.execute(
            """INSERT INTO diagnostic_records
            (diagnostic_key, entity, outcome, notes, evidence_before_json, recorded_at)
            VALUES (?, ?, ?, ?, ?, ?)""",
            (diagnostic_key.strip(), entity.strip(), outcome, notes.strip(), snapshot, recorded_at),
        )
        record_id = cursor.lastrowid
    return {
        "id": record_id,
        "diagnostic_key": diagnostic_key,
        "entity": entity,
        "outcome": outcome,
        "notes": notes.strip(),
        "evidence_before": json.loads(snapshot),
        "recorded_at": recorded_at,
    }


def get_diagnostic_history(
    limit: int = 50,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Return manually recorded diagnostic outcomes with their before-evidence snapshots."""
    path = _database_path(db_path)
    if not path.exists():
        return {"records": [], "count": 0}
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='diagnostic_records'"
        ).fetchone()
        if not exists:
            return {"records": [], "count": 0}
        rows = connection.execute(
            "SELECT * FROM diagnostic_records ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 200)),),
        ).fetchall()
    records = []
    for row in rows:
        item = dict(row)
        item["evidence_before"] = json.loads(item.pop("evidence_before_json"))
        records.append(item)
    return {"records": records, "count": len(records)}
