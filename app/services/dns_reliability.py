"""Resolver reliability and response-code trend analysis from imported DNS metadata."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any

from app.services.dns_intelligence import get_dns_query_history

RESOLVER_ERROR_CODES = {"SERVFAIL", "REFUSED", "TIMEOUT"}


def _summarise(events: list[dict[str, Any]]) -> dict[str, Any]:
    codes = Counter(event["response_code"] for event in events)
    total = len(events)
    failures = sum(codes[code] for code in RESOLVER_ERROR_CODES)
    return {
        "query_count": total,
        "response_code_counts": dict(sorted(codes.items())),
        "successful_responses": codes["NOERROR"],
        "negative_responses": codes["NXDOMAIN"],
        "resolver_errors": failures,
        "resolver_error_rate_percent": round(failures * 100 / total, 2) if total else None,
    }


def analyse_dns_resolver_reliability(
    limit: int = 500,
    window_seconds: int = 3600,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Compare adjacent time windows ending at the newest imported DNS event."""
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500.")
    if not 60 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be between 60 and 86400.")

    history = get_dns_query_history(limit=limit, db_path=db_path)
    events = history["events"]
    if not events:
        return {
            "events_analysed": 0,
            "window_seconds": window_seconds,
            "anchor_timestamp": None,
            "resolvers": [],
            "finding_count": 0,
            "findings": [],
            "limitations": [
                "Only explicitly imported DNS metadata is analysed.",
                "No active resolver probes or external DNS lookups are performed.",
            ],
        }

    parsed = [
        (event, datetime.fromisoformat(event["queried_at"]))
        for event in events
    ]
    anchor = max(timestamp for _, timestamp in parsed)
    current_start = anchor - timedelta(seconds=window_seconds)
    previous_start = current_start - timedelta(seconds=window_seconds)
    current: dict[str, list[dict[str, Any]]] = defaultdict(list)
    previous: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for event, timestamp in parsed:
        resolver = event.get("resolver_ip") or "unspecified"
        if current_start < timestamp <= anchor:
            current[resolver].append(event)
        elif previous_start < timestamp <= current_start:
            previous[resolver].append(event)

    resolver_reports = []
    findings = []
    for resolver in sorted(set(current) | set(previous)):
        recent = _summarise(current[resolver])
        earlier = _summarise(previous[resolver])
        enough_data = recent["query_count"] >= 3 and earlier["query_count"] >= 3
        delta = None
        if enough_data:
            delta = round(
                recent["resolver_error_rate_percent"]
                - earlier["resolver_error_rate_percent"],
                2,
            )
        report = {
            "resolver_ip": None if resolver == "unspecified" else resolver,
            "current_window": recent,
            "previous_window": earlier,
            "error_rate_change_percentage_points": delta,
            "comparison_status": "comparable" if enough_data else "insufficient_samples",
        }
        resolver_reports.append(report)
        if delta is not None and delta >= 20:
            findings.append({
                "signal": "dns_resolver_error_rate_increased",
                "resolver_ip": report["resolver_ip"],
                "previous_error_rate_percent": earlier["resolver_error_rate_percent"],
                "current_error_rate_percent": recent["resolver_error_rate_percent"],
                "change_percentage_points": delta,
                "priority": "review",
                "review_required": True,
                "attack_confirmed": False,
                "evidence": [
                    "The resolver error-response rate increased by at least 20 percentage points "
                    "between adjacent windows with at least three observations each."
                ],
            })

    return {
        "events_analysed": len(events),
        "window_seconds": window_seconds,
        "anchor_timestamp": anchor.isoformat(),
        "resolvers": resolver_reports,
        "findings": findings,
        "finding_count": len(findings),
        "method": (
            "Adjacent fixed-duration windows anchored to the newest imported event; "
            "SERVFAIL, REFUSED, and TIMEOUT count as resolver errors."
        ),
        "limitations": [
            "Only explicitly imported DNS metadata is analysed; "
            "automatic DNS capture is not enabled.",
            "NXDOMAIN is reported separately as a negative response and is not counted "
            "as a resolver outage.",
            "A response-code change can reflect normal domain or application behaviour, filtering, "
            "transient network conditions, or resolver policy.",
            "At least three observations in each window are required for comparison; sparse data "
            "is reported as insufficient rather than treated as healthy.",
            "These deterministic comparisons do not prove root cause, attack, "
            "or service-level availability.",
            "No DNS packet payloads are stored and no external DNS lookup is performed.",
        ],
        "attack_confirmed": False,
    }
