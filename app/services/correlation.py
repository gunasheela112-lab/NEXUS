"""Cross-layer correlation of independently observed NEXUS evidence."""

# ruff: noqa: I001
import ipaddress
import sqlite3
from pathlib import Path
from typing import Any

from app.services.alerts import get_alert_history
from app.services.discovery_history import get_discovery_events
from app.services.dns_intelligence import analyse_dns_intelligence, get_dns_query_history
from app.services.events import detect_network_events
from app.services.history import get_network_snapshots


SEVERITY_RANK = {"critical": 0, "high": 1, "warning": 2, "review": 2, "info": 3}


def _normalise_entity(value: object) -> str | None:
    """Canonicalise IP addresses and match other explicit identifiers exactly."""
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return candidate.casefold()


def correlate_evidence(evidence: list[dict[str, Any]]) -> dict[str, object]:
    """Group evidence only when distinct observation sources share an entity."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in evidence:
        entity = _normalise_entity(item.get("entity"))
        source = item.get("source")
        if entity is not None and isinstance(source, str) and source.strip():
            grouped.setdefault(entity, []).append(item)

    correlations: list[dict[str, object]] = []
    correlated_evidence = 0
    for entity, items in sorted(grouped.items()):
        sources = sorted({str(item["source"]) for item in items})
        if len(sources) < 2:
            continue
        severity = min(
            (str(item.get("severity", "info")) for item in items),
            key=lambda value: SEVERITY_RANK.get(value, 4),
        )
        correlated_evidence += len(items)
        correlations.append(
            {
                "entity": entity,
                "severity": severity,
                "source_count": len(sources),
                "sources": sources,
                "evidence_count": len(items),
                "evidence": items,
                "interpretation": (
                    "Distinct NEXUS observation sources refer to the same entity. "
                    "This is a lead for human review, not proof of an attack or cause."
                ),
                "recommended_action": (
                    "Review timestamps and supporting observations, confirm the entity, "
                    "and verify whether the combined activity is expected."
                ),
                "attack_confirmed": False,
            }
        )

    accepted_evidence_count = sum(len(items) for items in grouped.values())
    return {
        "available": bool(grouped),
        "correlations": correlations,
        "count": len(correlations),
        "evidence_count": accepted_evidence_count,
        "uncorrelated_count": accepted_evidence_count - correlated_evidence,
        "attack_confirmed": False,
        "method": (
            "Canonical IP matching or exact case-insensitive identifier matching "
            "across distinct sources."
        ),
        "limitations": [
            "Matching identifiers do not prove that observations share a cause.",
            "Different labels for the same physical device are not automatically merged.",
            (
                "Only currently active alerts and the latest available event "
                "observations are included."
            ),
            "A missing correlation does not mean the network is safe.",
        ],
    }


def build_correlation_analysis(
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Collect current network, discovery, and active health-alert evidence."""
    evidence: list[dict[str, Any]] = []
    path = Path(db_path or "data/nexus.db")
    if db_path is None:
        import os

        path = Path(os.getenv("NEXUS_DATABASE_PATH", str(path)))
    if path.exists():
        with sqlite3.connect(path) as connection:
            snapshot_table = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='network_snapshots'"
            ).fetchone()
    else:
        snapshot_table = None
    snapshots = (
        get_network_snapshots(limit=2, db_path=db_path) if snapshot_table else []
    )
    network_events = detect_network_events(snapshots)
    if path.exists():
        with sqlite3.connect(path) as connection:
            discovery_table = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='discovery_scans'"
            ).fetchone()
    else:
        discovery_table = None
    discovery_events = (
        get_discovery_events(db_path)
        if discovery_table
        else {
            "available": False,
            "message": "No discovery scans are recorded.",
            "events": [],
            "count": 0,
        }
    )
    alert_history = get_alert_history(db_path=db_path)
    dns_history = get_dns_query_history(limit=100, db_path=db_path)
    dns_intelligence = analyse_dns_intelligence(db_path=db_path, limit=100)

    for event in dns_history.get("events", []):
        domain = event.get("query_name")
        if domain:
            evidence.append({
                "entity": str(domain),
                "source": "dns_query",
                "signal": "dns_query_observed",
                "severity": "info",
                "message": (
                    f"DNS {event.get('query_type', 'query')} returned "
                    f"{event.get('response_code', 'unknown')}."
                ),
                "timestamp": event.get("queried_at"),
            })

    for finding in dns_intelligence.get("findings", []):
        domain = finding.get("query_name")
        if domain:
            evidence.append({
                "entity": str(domain),
                "source": "dns_intelligence",
                "signal": finding.get("signal", "dns_finding"),
                "severity": (
                    "warning"
                    if finding.get("signal") in {
                        "dns_domain_threat_indicator_match",
                        "dns_resolver_error_burst",
                    }
                    else "review"
                ),
                "message": (
                    f"DNS intelligence signal: {finding.get('signal', 'review')}."
                ),
                "timestamp": finding.get("observed_at"),
            })

    for event in network_events.get("events", []):
        entity = event.get("interface")
        if entity:
            evidence.append(
                {
                    "entity": str(entity),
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
                    "source": "health_alert",
                    "signal": alert.get("alert_type", "health_alert"),
                    "severity": alert.get("severity", "warning"),
                    "message": alert.get("message", "Health alert is active."),
                    "timestamp": alert.get("updated_at"),
                }
            )

    result = correlate_evidence(evidence)
    result["sources"] = {
        "network_events_available": network_events.get("available", False),
        "discovery_events_available": discovery_events.get("available", False),
        "active_alerts": alert_history.get("active_count", 0),
        "dns_events": dns_history.get("count", 0),
        "dns_findings": dns_intelligence.get("finding_count", 0),
    }
    return result
