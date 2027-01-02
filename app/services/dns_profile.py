"""Descriptive DNS query behaviour profiles from imported metadata."""

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from app.services.dns_intelligence import get_dns_query_history


def _top_counts(counter: Counter[str], limit: int = 10) -> list[dict[str, Any]]:
    """Return deterministic count and share summaries."""
    total = sum(counter.values())
    return [
        {
            "value": value,
            "count": count,
            "share_percent": round(count * 100 / total, 2) if total else 0.0,
        }
        for value, count in sorted(
            counter.items(),
            key=lambda item: (-item[1], item[0]),
        )[:limit]
    ]


def profile_dns_query_behaviour(
    limit: int = 500,
    window_seconds: int = 3600,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Summarise query mix and activity concentration without threat scoring."""
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500.")
    if not 60 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be between 60 and 86400.")

    history = get_dns_query_history(limit=limit, db_path=db_path)
    if not history["events"]:
        return {
            "events_analysed": 0,
            "window_seconds": window_seconds,
            "anchor_timestamp": None,
            "unique_domains": 0,
            "unique_resolvers": 0,
            "query_types": [],
            "response_codes": [],
            "top_domains": [],
            "resolver_activity": [],
            "source_activity": [],
            "nxdomain_domains": [],
            "limitations": [
                "No imported DNS query metadata is available.",
                "This profile is descriptive and does not classify malicious activity.",
            ],
        }

    parsed = [
        (
            event,
            datetime.fromisoformat(event["queried_at"].replace("Z", "+00:00")),
        )
        for event in history["events"]
    ]
    anchor = max(timestamp for _, timestamp in parsed)
    start = anchor - timedelta(seconds=window_seconds)
    recent = [
        event
        for event, timestamp in parsed
        if start < timestamp <= anchor
    ]

    query_types = Counter(event["query_type"] for event in recent)
    response_codes = Counter(event["response_code"] for event in recent)
    domains = Counter(event["query_name"] for event in recent)
    sources = Counter(event["source"] for event in recent)
    resolver_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    nxdomain_domains = Counter()
    for event in recent:
        resolver_events[event.get("resolver_ip") or "unspecified"].append(event)
        if event["response_code"] == "NXDOMAIN":
            nxdomain_domains[event["query_name"]] += 1

    resolver_activity = []
    for resolver, events in sorted(resolver_events.items()):
        codes = Counter(event["response_code"] for event in events)
        resolver_activity.append({
            "resolver_ip": None if resolver == "unspecified" else resolver,
            "query_count": len(events),
            "unique_domains": len({event["query_name"] for event in events}),
            "response_codes": _top_counts(codes, limit=5),
            "error_count": sum(codes[code] for code in ("SERVFAIL", "REFUSED", "TIMEOUT")),
            "error_rate_percent": round(
                sum(codes[code] for code in ("SERVFAIL", "REFUSED", "TIMEOUT"))
                * 100 / len(events),
                2,
            ),
        })

    return {
        "events_analysed": len(recent),
        "window_seconds": window_seconds,
        "anchor_timestamp": anchor.astimezone(UTC).isoformat(),
        "unique_domains": len(domains),
        "unique_resolvers": len(resolver_events),
        "query_types": _top_counts(query_types),
        "response_codes": _top_counts(response_codes),
        "top_domains": _top_counts(domains),
        "resolver_activity": resolver_activity,
        "source_activity": _top_counts(sources),
        "nxdomain_domains": _top_counts(nxdomain_domains),
        "method": (
            "Counts and percentage shares of imported DNS metadata in the bounded "
            "window; resolver error rate includes SERVFAIL, REFUSED, and TIMEOUT."
        ),
        "limitations": [
            "Only the most recent bounded set of imported events is available to this profile.",
            "A high query count or concentrated domain distribution can be normal "
            "application behaviour.",
            "Resolver error rates depend on the imported observations and do not "
            "measure end-to-end DNS availability.",
            "NXDOMAIN is a negative answer and is not counted as a resolver transport error.",
            "Missing, sampled, or differently sourced events can change the observed distribution.",
            "This profile does not infer user identity, device ownership, malicious "
            "intent, or root cause.",
            "No active DNS probes, external lookups, packet payload capture, "
            "or configuration changes occur.",
        ],
    }
