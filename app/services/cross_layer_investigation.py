"""Unified cross-layer investigation from saved and explicitly supplied metadata."""

from collections import defaultdict
from pathlib import Path
from typing import Any

from app.services.alerts import get_alert_history
from app.services.correlation import correlate_evidence
from app.services.discovery_history import get_discovery_events
from app.services.dns_intelligence import get_dns_query_history
from app.services.exposure_intelligence import build_service_exposure_intelligence
from app.services.security_event_intelligence import analyse_security_events

SEVERITY_BY_PRIORITY = {
    "high": "high",
    "critical": "critical",
    "moderate": "warning",
    "elevated": "warning",
    "low": "info",
}


def build_cross_layer_investigation(
    events: list[dict[str, Any]] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Join DNS, authorised discovery, exposure, health alerts and supplied security events."""
    supplied_events = events or []
    if len(supplied_events) > 500:
        raise ValueError("A maximum of 500 security events can be analysed.")
    security = (
        analyse_security_events(supplied_events)
        if supplied_events
        else {"available": False, "events_analysed": 0, "findings": [], "finding_count": 0}
    )
    dns = get_dns_query_history(limit=500, db_path=db_path)
    discovery = get_discovery_events(db_path=db_path)
    exposure = build_service_exposure_intelligence(db_path=db_path)
    alerts = get_alert_history(db_path=db_path)
    evidence: list[dict[str, Any]] = []

    for event in dns.get("events", []):
        for address in event.get("response_ips", []):
            evidence.append({
                "entity": address,
                "source": "dns_answer",
                "signal": "dns_answer_observed",
                "severity": "info",
                "timestamp": event.get("queried_at"),
            })

    for event in discovery.get("events", []):
        address = event.get("ip_address")
        if address:
            evidence.append({
                "entity": address,
                "source": "lan_discovery",
                "signal": event.get("type", "discovery_change"),
                "severity": event.get("severity", "info"),
            })

    for finding in exposure.get("findings", []):
        address = finding.get("entity")
        if address:
            evidence.append({
                "entity": address,
                "source": "service_exposure",
                "signal": finding.get("signal", "new_service_exposure"),
                "severity": SEVERITY_BY_PRIORITY.get(finding.get("priority"), "warning"),
            })

    for alert in alerts.get("active", []):
        target = alert.get("target")
        if target:
            evidence.append({
                "entity": target,
                "source": "health_alert",
                "signal": alert.get("alert_type", "health_alert"),
                "severity": alert.get("severity", "warning"),
                "timestamp": alert.get("updated_at"),
            })

    for finding in security.get("findings", []):
        severity = SEVERITY_BY_PRIORITY.get(finding.get("priority"), "warning")
        for field in ("source_ip", "target_ip"):
            address = finding.get(field)
            if address:
                evidence.append({
                    "entity": address,
                    "source": "security_event",
                    "signal": finding.get("signal", "security_event_pattern"),
                    "severity": severity,
                    "event_count": finding.get("event_count", 0),
                    "matched_role": field,
                })

    correlations = correlate_evidence(evidence)
    source_counts: dict[str, int] = defaultdict(int)
    for item in evidence:
        source_counts[item["source"]] += 1

    return {
        "available": bool(evidence),
        "evidence_count": len(evidence),
        "source_counts": dict(sorted(source_counts.items())),
        "correlation_count": correlations["count"],
        "correlations": correlations["correlations"],
        "security_event_summary": {
            "available": security.get("available", False),
            "events_analysed": security.get("events_analysed", 0),
            "finding_count": security.get("finding_count", 0),
            "findings": security.get("findings", []),
        },
        "data_sources": {
            "dns_records": dns.get("count", 0),
            "discovery_comparison_available": discovery.get("available", False),
            "discovery_events": discovery.get("count", 0),
            "service_exposure_available": exposure.get("available", False),
            "service_exposure_findings": exposure.get("count", 0),
            "active_health_alerts": alerts.get("active_count", 0),
        },
        "method": (
            "Exact canonical IP matching across DNS answer metadata, authorised LAN "
            "discovery changes, newly responding service ports, active health alerts, "
            "and patterns in security events supplied with this request. Only distinct "
            "observation sources are correlated."
        ),
        "limitations": [
            "Supplied security events are analysed in memory and are not stored.",
            (
                "Saved DNS, discovery, exposure, and alert records may contain real "
                "local network identifiers; keep the database local."
            ),
            (
                "DNS answer and IP matches can be ambiguous because of shared hosting, "
                "NAT, proxies, CDNs, or address reuse."
            ),
            (
                "Discovery and exposure evidence exists only when comparable "
                "authorised scans are available."
            ),
            (
                "A matching entity does not prove common cause, communication, "
                "compromise, or attack."
            ),
            (
                "No packet payloads are inspected, no live probes are launched, "
                "and no network or account settings are changed."
            ),
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
