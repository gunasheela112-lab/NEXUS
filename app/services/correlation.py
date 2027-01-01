"""Cross-layer correlation of independently observed NEXUS evidence."""

from pathlib import Path
from typing import Any

from app.services.alerts import get_alert_history
from app.services.discovery_history import get_discovery_events
from app.services.events import detect_network_events
from app.services.health_history import _database_path
from app.services.history import get_network_snapshots
from app.services.investigation_report import build_investigation_report

SEVERITY_RANK = {"critical": 0, "high": 1, "warning": 2, "review": 2, "info": 3}


def correlate_evidence(evidence: list[dict[str, Any]]) -> dict[str, object]:
    """Group evidence only when distinct signal sources refer to the same entity."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in evidence:
        entity = item.get("entity")
        source = item.get("source")
        if isinstance(entity, str) and entity.strip() and isinstance(source, str):
            grouped.setdefault(entity.strip().lower(), []).append(item)

    correlations: list[dict[str, object]] = []
    for entity, items in sorted(grouped.items()):
        sources = sorted({str(item["source"]) for item in items})
        if len(sources) < 2:
            continue
        severity = min(
            (str(item.get("severity", "info")) for item in items),
            key=lambda value: SEVERITY_RANK.get(value, 4),
        )
        correlations.append(
            {
                "entity": entity,
                "display_name": next(
                    (str(item.get("display_name")) for item in items if item.get("display_name")),
                    entity,
                ),
                "severity": severity,
                "source_count": len(sources),
                "sources": sources,
                "evidence_count": len(items),
                "evidence": items,
                "interpretation": (
                    "Independent NEXUS signal categories refer to the same observed entity. "
                    "This is a correlation for human review, not proof of an attack or cause."
                ),
                "recommended_action": (
                    "Review each supporting observation, confirm the entity identity, "
                    "and verify whether the combined activity is expected."
                ),
                "attack_confirmed": False,
            }
        )

    return {
        "available": bool(evidence),
        "correlations": correlations,
        "count": len(correlations),
        "evidence_count": len(evidence),
        "uncorrelated_count": len(evidence) - sum(
            len(item["evidence"]) for item in correlations
        ),
        "attack_confirmed": False,
        "limitations": [
            "Evidence is joined by an exact observed IP, interface name, or target label only.",
            "Different labels for the same physical device are not automatically merged.",
            "Correlation does not establish causation, malicious intent, or compromise.",
            "Only currently active alerts and the latest available event/report observations are included.",
        ],
    }


def build_correlation_analysis(
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Collect current network, discovery, security, and alert evidence for correlation."""
    evidence: list[dict[str, Any]] = []
    snapshots = get_network_snapshots(limit=2, db_path=db_path)
    network_events = detect_network_events(snapshots)
    discovery_events = get_discovery_events(db_path)
    alert_history = get_alert_history(db_path=db_path)
    report_result = build_investigation_report(db_path)

    for event in network_events.get("events", []):
        entity = event.get("interface")
        if entity:
            evidence.append(
                {
                    "entity": str(entity),
                    "display_name": str(entity),
                    "source": "network_change",
                    "signal": event.get("type", "network_event"),
                    "severity": event.get("severity", "info"),
                    "message": event.get("message", "Network change observed."),
                }
            )

    for event in discovery_events.get("events", []):
        entity = event.get("ip_address")
        if entity:
            evidence.append(
                {
                    "entity": str(entity),
                    "display_name": str(entity),
                    "source": "lan_discovery",
                    "signal": event.get("type", "discovery_event"),
                    "severity": event.get("severity", "info"),
                    "message": event.get("message", "LAN discovery change observed."),
                }
            )

    for alert in alert_history.get("active", []):
        target = alert.get("target")
        if target:
            evidence.append(
                {
                    "entity": str(target),
                    "display_name": str(target),
                    "source": "health_alert",
                    "signal": alert.get("alert_type", "health_alert"),
                    "severity": alert.get("severity", "warning"),
                    "message": alert.get("message", "Health alert is active."),
                }
            )

    report = report_result.get("report")
    if isinstance(report, dict):
        assessment = report.get("security_assessment", {})
        for finding in assessment.get("findings", []):
            entity = finding.get("ip_address")
            if entity:
                evidence.append(
                    {
                        "entity": str(entity),
                        "display_name": str(entity),
                        "source": "security_assessment",
                        "signal": finding.get("signal", "security_review"),
                        "severity": finding.get("risk_level", "info"),
                        "message": str(finding.get("reason", "Security review finding.")),
                    }
                )

    result = correlate_evidence(evidence)
    result["sources"] = {
        "network_events_available": network_events.get("available", False),
        "discovery_events_available": discovery_events.get("available", False),
        "active_alerts": alert_history.get("active_count", 0),
        "security_report_available": bool(report_result.get("available", False)),
    }
    return result
