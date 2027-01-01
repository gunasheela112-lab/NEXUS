"""Correlate supplied security events with recent DNS answer metadata."""

from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from app.services.dns_intelligence import (
    analyse_dns_intelligence,
    get_dns_query_history,
)
from app.services.security_event_intelligence import analyse_security_events

CORRELATION_WINDOW_SECONDS = 300


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def correlate_security_events_with_dns(
    events: list[dict[str, Any]],
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Link event IPs to recent DNS answers without retaining supplied event records."""
    analysis = analyse_security_events(events)
    dns_history = get_dns_query_history(limit=500, db_path=db_path)
    dns_intelligence = analyse_dns_intelligence(db_path=db_path, limit=500)
    threat_domains = {
        (item.get("query_name"), item.get("observed_at"))
        for item in dns_intelligence.get("findings", [])
        if item.get("signal") == "dns_domain_threat_indicator_match"
    }

    normalised_events = []
    for event in events:
        normalised_events.append({
            "event_type": event["event_type"],
            "source_ip": str(ip_address(str(event["source_ip"]))),
            "target_ip": (
                str(ip_address(str(event["target_ip"])))
                if event.get("target_ip")
                else None
            ),
            "timestamp": _parse_timestamp(event["timestamp"]),
        })

    correlations: list[dict[str, object]] = []
    for event in normalised_events:
        event_time = event["timestamp"]
        event_ips = {
            field: event[field]
            for field in ("source_ip", "target_ip")
            if event.get(field)
        }
        for dns_event in dns_history.get("events", []):
            if dns_event.get("response_code") != "NOERROR":
                continue
            dns_time = _parse_timestamp(dns_event["queried_at"])
            elapsed = (event_time - dns_time).total_seconds()
            if not 0 <= elapsed <= CORRELATION_WINDOW_SECONDS:
                continue
            for matched_field, event_ip in event_ips.items():
                if event_ip not in dns_event.get("response_ips", []):
                    continue
                threat_match = (
                    dns_event.get("query_name"),
                    dns_event.get("queried_at"),
                ) in threat_domains
                correlations.append({
                    "event_type": event["event_type"],
                    "matched_field": matched_field,
                    "matched_ip": event_ip,
                    "query_name": dns_event["query_name"],
                    "dns_timestamp": dns_event["queried_at"],
                    "event_timestamp": event["timestamp"].isoformat(),
                    "elapsed_seconds": round(elapsed, 2),
                    "domain_indicator_match": threat_match,
                    "priority": "review" if threat_match else "informational",
                    "attack_confirmed": False,
                    "interpretation": (
                        "The event IP matches an address returned by a recent DNS query. "
                        "This does not prove the event was caused by or connected to that query."
                    ),
                })
                if len(correlations) >= 200:
                    break
            if len(correlations) >= 200:
                break

    correlations.sort(
        key=lambda item: (
            str(item["event_timestamp"]),
            str(item["query_name"]),
            str(item["matched_ip"]),
        ),
        reverse=True,
    )
    return {
        "available": bool(correlations),
        "events_analysed": analysis["events_analysed"],
        "dns_records_considered": dns_history.get("count", 0),
        "correlation_count": len(correlations),
        "correlations": correlations,
        "window_seconds": CORRELATION_WINDOW_SECONDS,
        "method": (
            "Exact IP matching between supplied event source/target addresses and "
            "successful DNS answer addresses, where the DNS observation precedes "
            "the event by no more than five minutes."
        ),
        "limitations": [
            "Submitted security event records are analysed in memory and are not stored.",
            "Only the latest 500 locally stored DNS metadata records are considered.",
            "Shared hosting, CDNs, proxies, NAT, and address reuse can create ambiguous matches.",
            (
                "A DNS answer and a later event involving the same IP do not prove "
                "causation or communication."
            ),
            "Domain indicator matches require an active locally imported indicator.",
            (
                "No usernames, passwords, raw log lines, or packet payloads are "
                "retained by this analysis."
            ),
            "No attack is confirmed and no network or account action is performed.",
        ],
        "attack_confirmed": False,
    }
