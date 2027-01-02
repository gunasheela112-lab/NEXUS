"""Unified cross-layer investigation from saved and explicitly supplied metadata."""

from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.alerts import get_alert_history
from app.services.collector_source_identity import configured_collector_source_id
from app.services.correlation import correlate_evidence
from app.services.discovery_history import get_discovery_events
from app.services.dns_intelligence import get_dns_query_history
from app.services.evidence_integrity import seal_evidence_record
from app.services.evidence_source_matching import match_evidence_to_trusted_source
from app.services.evidence_source_verification import (
    assess_evidence_source,
    assess_evidence_source_verification,
)
from app.services.exposure_intelligence import build_service_exposure_intelligence
from app.services.security_event_intelligence import analyse_security_events

COLLECTION_METHODS = {
    "dns_answer": "read_saved_dns_query_metadata",
    "lan_discovery": "compare_authorised_discovery_scan_metadata",
    "service_exposure": "derive_from_authorised_scan_port_changes",
    "health_alert": "read_saved_health_alert_metadata",
    "security_event": "analyse_caller_supplied_structured_event_batch",
}


def _attach_collection_provenance(
    evidence: list[dict[str, Any]],
    collected_at: str,
    db_path: str | Path | None = None,
) -> None:
    """Attach traceability metadata without asserting source authenticity."""
    for item in evidence:
        source = item["source"]
        configured_source_id = configured_collector_source_id(source)
        item["collection_provenance"] = {
            "collection_method": COLLECTION_METHODS[source],
            "collected_at": collected_at,
            "source_identity_category": source,
            "source_record_reference_status": (
                "not_available" if source == "security_event" else "derived_from_saved_records"
            ),
            "source_authenticity": "not_verified",
            "record_integrity": "not_checked",
            "source_verification": assess_evidence_source(source),
            "source_identity_configured": configured_source_id is not None,
            "source_registry_match": match_evidence_to_trusted_source(
                source, configured_source_id, db_path=db_path
            ),
            "timestamp_interpretation": (
                "source_observation_time" if item.get("timestamp")
                else "observation_time_not_available"
            ),
        }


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

    collection_time = datetime.now(UTC).isoformat()
    _attach_collection_provenance(evidence, collection_time, db_path)
    evidence = [seal_evidence_record(item) for item in evidence]
    correlations = correlate_evidence(evidence)
    source_counts: dict[str, int] = defaultdict(int)
    for item in evidence:
        source_counts[item["source"]] += 1

    return {
        "available": bool(evidence),
        "evidence_count": len(evidence),
        "collection_batch": {
            "collected_at": collection_time,
            "evidence_items_with_provenance": len(evidence),
            "source_authenticity": "not_verified",
            "record_integrity": "not_checked",
        },
        "source_counts": dict(sorted(source_counts.items())),
        "source_verification": assess_evidence_source_verification(evidence),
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
            "Collection provenance records NEXUS processing context, not independently "
            "verified source identity or authenticity.",
            "No source category is trusted by default; source identity and record "
            "integrity verification are not yet configured.",
            "Collection timestamps describe when NEXUS assembled the evidence, not "
            "when the underlying event necessarily occurred.",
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
