"""Unified incident timeline assembled from persisted NEXUS evidence."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.alerts import get_alert_history
from app.services.anomalies import build_behavioural_anomalies
from app.services.diagnostics import get_diagnostic_history
from app.services.investigation_cases import list_investigation_cases
from app.services.risk import build_risk_priorities


def build_incident_intelligence(
    db_path: str | Path | None = None,
    limit: int = 100,
) -> dict[str, object]:
    """Build a chronological, evidence-linked view without asserting causation."""
    alerts = get_alert_history(limit=limit, db_path=db_path)
    diagnostics = get_diagnostic_history(limit=limit, db_path=db_path)
    cases = list_investigation_cases(db_path=db_path)
    anomalies = build_behavioural_anomalies(db_path=db_path)
    risks = build_risk_priorities(db_path=db_path)
    timeline: list[dict[str, Any]] = []

    def add(
        timestamp: str | None,
        event_type: str,
        entity: str,
        title: str,
        detail: str,
        source: str,
        severity: str = "info",
        reference: str | int | None = None,
    ) -> None:
        timeline.append({
            "timestamp": timestamp or "",
            "event_type": event_type,
            "entity": entity,
            "title": title,
            "detail": detail,
            "source": source,
            "severity": severity,
            "reference": reference,
        })

    for event in alerts.get("events", []):
        add(
            event.get("timestamp"), "alert_" + str(event.get("event", "event")),
            str(event.get("target", "unknown")), str(event.get("message", "Health alert event")),
            str(event.get("alert_type", "")).replace("_", " "), "health_alert",
            str(event.get("severity", "info")), event.get("id"),
        )
    for alert in alerts.get("active", []):
        add(
            alert.get("updated_at"), "active_alert", str(alert.get("target", "unknown")),
            str(alert.get("message", "Active health alert")), str(alert.get("alert_type", "")),
            "active_health_alert", str(alert.get("severity", "warning")), alert.get("id"),
        )
    for case in cases.get("cases", []):
        report = case.get("report", {})
        scan = report.get("scan", {}) if isinstance(report, dict) else {}
        add(
            case.get("created_at"), "case_created", str(scan.get("subnet", "network")),
            str(case.get("title", "Investigation case")),
            f"Case status: {case.get('status', 'open')}. {case.get('notes', '')}".strip(),
            "investigation_case", "info", case.get("id"),
        )
    for record in diagnostics.get("records", []):
        add(
            record.get("recorded_at"), "diagnostic_outcome", str(record.get("entity", "unknown")),
            str(record.get("diagnostic_key", "Diagnostic outcome")),
            f"Outcome: {record.get('outcome', 'inconclusive')}. {record.get('notes', '')}".strip(),
            "diagnostic_history", "info", record.get("id"),
        )

    generated_at = datetime.now(UTC).isoformat()
    for anomaly in anomalies.get("anomalies", []):
        add(
            generated_at, "current_anomaly", str(anomaly.get("entity", "unknown")),
            str(anomaly.get("category", "Anomaly")).replace("_", " "),
            " ".join(str(value) for value in anomaly.get("evidence", [])),
            str(anomaly.get("source", "behavioural_anomaly")),
            str(anomaly.get("severity", "info")),
        )
    for item in risks.get("priorities", []):
        add(
            generated_at, "current_risk_priority", str(item.get("entity", "unknown")),
            f"Risk review priority: {item.get('priority', 'low')} ({item.get('score', 0)}/100)",
            "; ".join(str(value) for value in item.get("score_explanation", [])),
            "risk_prioritisation", str(item.get("priority", "low")),
        )

    timeline.sort(key=lambda item: (str(item["timestamp"]), str(item["event_type"])), reverse=True)
    timeline = timeline[: max(1, min(limit, 200))]
    source_counts = {
        "alert_events": len(alerts.get("events", [])),
        "active_alerts": len(alerts.get("active", [])),
        "investigation_cases": len(cases.get("cases", [])),
        "diagnostic_outcomes": len(diagnostics.get("records", [])),
        "current_anomalies": len(anomalies.get("anomalies", [])),
        "current_risk_priorities": len(risks.get("priorities", [])),
    }
    return {
        "available": any(source_counts.values()),
        "generated_at": generated_at,
        "count": len(timeline),
        "timeline": timeline,
        "source_counts": source_counts,
        "limitations": [
            "Current anomaly and risk entries are snapshots generated when this endpoint "
            "is requested, not historical detections.",
            "Historical entries use their source timestamps; timestamps from different "
            "subsystems may represent different observation windows.",
            "Events are grouped by exact displayed entity only; shared timing or "
            "identifiers do not prove a common cause.",
            "This view does not confirm attacks, vulnerabilities, root causes, or "
            "successful remediation.",
            "The timeline is read-only and does not execute diagnostics or change "
            "network settings.",
        ],
    }
