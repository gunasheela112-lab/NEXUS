"""Unified, explainable network behaviour triage from local and supplied evidence."""

from ipaddress import ip_address
from pathlib import Path
from typing import Any

from app.services.anomalies import build_behavioural_anomalies
from app.services.dns_intelligence import analyse_dns_intelligence
from app.services.security_dns_correlation import correlate_security_events_with_dns
from app.services.security_event_intelligence import analyse_security_events


def build_network_behaviour_intelligence(
    events: list[dict[str, Any]],
    trusted_sources: list[str] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Combine independent signals while clearly annotating operator-trusted sources."""
    trusted = set()
    for value in trusted_sources or []:
        try:
            trusted.add(str(ip_address(value)))
        except ValueError as exc:
            raise ValueError(f"Invalid trusted source IP address: {value}") from exc
    if len(trusted) > 50:
        raise ValueError("A maximum of 50 trusted source addresses is allowed.")

    security = analyse_security_events(events)
    dns = analyse_dns_intelligence(db_path=db_path, limit=500)
    anomalies = build_behavioural_anomalies(db_path=db_path)
    dns_correlation = correlate_security_events_with_dns(events, db_path=db_path)

    findings: list[dict[str, object]] = []
    for item in security.get("findings", []):
        source = item.get("source_ip")
        expected = source in trusted
        findings.append({
            "signal": item["signal"],
            "entity": source or "unspecified source",
            "related_entity": item.get("target_ip"),
            "priority": "expected_activity" if expected else item["priority"],
            "confidence": item.get("confidence", "low"),
            "confidence_basis": item.get("confidence_basis", ""),
            "benign_explanations": item.get("benign_explanations", []),
            "suppressed_from_priority": expected,
            "evidence": item.get("evidence", []),
            "context": (
                "Source was explicitly marked trusted for this analysis batch."
                if expected else
                "No trusted-source annotation was supplied for this source."
            ),
            "recommended_review": item.get("recommended_review"),
            "attack_confirmed": False,
        })

    for item in dns.get("findings", []):
        findings.append({
            "signal": item.get("signal", "dns_review"),
            "entity": item.get("query_name", "DNS"),
            "related_entity": item.get("resolver_ip"),
            "priority": item.get("priority", "review"),
            "suppressed_from_priority": False,
            "evidence": item.get("evidence", []),
            "context": (
                "DNS metadata observation; no client-device attribution is available "
                "in the stored DNS record."
            ),
            "attack_confirmed": False,
        })

    for item in anomalies.get("anomalies", []):
        findings.append({
            "signal": item.get("category", "network_anomaly"),
            "entity": item.get("entity", "unknown"),
            "related_entity": None,
            "priority": item.get("severity", "informational"),
            "suppressed_from_priority": False,
            "evidence": item.get("evidence", []),
            "context": "Historical network observation; verify with the asset owner.",
            "attack_confirmed": False,
        })

    active_findings = [
        item for item in findings if not item["suppressed_from_priority"]
    ]
    rank = {"high": 0, "moderate": 1, "review": 2, "warning": 2, "informational": 3}
    active_findings.sort(
        key=lambda item: (
            rank.get(str(item["priority"]), 4),
            str(item["entity"]),
            str(item["signal"]),
        )
    )
    expected_count = sum(bool(item["suppressed_from_priority"]) for item in findings)
    return {
        "available": bool(security.get("available") or dns.get("available")
                          or anomalies.get("available")),
        "events_analysed": security["events_analysed"],
        "finding_count": len(findings),
        "active_finding_count": len(active_findings),
        "expected_activity_count": expected_count,
        "findings": active_findings + [
            item for item in findings if item["suppressed_from_priority"]
        ],
        "dns_event_correlations": dns_correlation.get("correlations", []),
        "correlation_count": dns_correlation.get("correlation_count", 0),
        "source_availability": {
            "supplied_security_events": True,
            "stored_dns_metadata": bool(dns.get("available")),
            "historical_network_anomalies": bool(anomalies.get("available")),
        },
        "method": (
            "Deterministic aggregation of supplied structured security events, stored DNS "
            "metadata, and historical network anomalies. Cross-layer links are reported "
            "only when the DNS correlation engine finds an exact IP match within its "
            "five-minute window. Trusted-source annotations apply only to supplied "
            "security-event findings in this analysis."
        ),
        "limitations": [
            "Trusted-source annotations are operator context, not identity verification; "
            "they do not erase evidence or change stored history.",
            "DNS records do not include client IP attribution, so DNS-only findings cannot "
            "be assigned to a device or source address.",
            "DNS and event matches can be ambiguous due to NAT, proxies, CDNs, shared hosting, "
            "and address reuse.",
            "Historical anomalies may refer to different observation periods and are not "
            "assumed to be simultaneous.",
            "No finding proves malicious intent, compromise, or a common cause.",
            "Submitted event records are analysed in memory and are not persisted by this feature.",
            "No packet payloads are captured, no external service is contacted, and no "
            "network or account action is performed.",
        ],
        "attack_confirmed": False,
    }
