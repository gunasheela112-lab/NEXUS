"""Passive analysis of supplied, structured security event records."""

# ruff: noqa: E501

from collections import defaultdict
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

AUTH_FAILURE_THRESHOLD = 5
PORT_DIVERSITY_THRESHOLD = 8
TARGET_DIVERSITY_THRESHOLD = 8
WINDOW_SECONDS = 60


def _timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        raise ValueError("Each event must include an ISO 8601 timestamp.")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def analyse_security_events(events: list[dict[str, Any]]) -> dict[str, object]:
    """Detect repeated failures and broad connection patterns in supplied event data."""
    if not events:
        raise ValueError("Provide at least one security event.")
    if len(events) > 500:
        raise ValueError("A maximum of 500 events can be analysed at once.")

    normalised = []
    for event in events:
        event_type = event.get("event_type")
        if event_type not in ("authentication_failure", "connection_attempt"):
            raise ValueError("Unsupported event_type.")
        try:
            source = str(ip_address(str(event.get("source_ip", ""))))
            target_value = event.get("target_ip")
            target = str(ip_address(str(target_value))) if target_value else None
            timestamp = _timestamp(event.get("timestamp"))
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Invalid event address or timestamp: {exc}") from exc
        port = event.get("destination_port")
        if port is not None and (
            not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535
        ):
            raise ValueError("destination_port must be between 1 and 65535.")
        normalised.append({
            "event_type": event_type,
            "source_ip": source,
            "target_ip": target,
            "destination_port": port,
            "timestamp": timestamp,
        })

    normalised.sort(key=lambda item: item["timestamp"])
    findings = []
    auth_groups: dict[tuple[str, str | None], list[datetime]] = defaultdict(list)
    attempts_by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in normalised:
        if event["event_type"] == "authentication_failure":
            auth_groups[(event["source_ip"], event["target_ip"])].append(event["timestamp"])
        elif event["event_type"] == "connection_attempt":
            attempts_by_source[event["source_ip"]].append(event)

    for (source, target), timestamps in auth_groups.items():
        matching_window = next(
            (
                timestamps[index:index + AUTH_FAILURE_THRESHOLD]
                for index in range(len(timestamps) - AUTH_FAILURE_THRESHOLD + 1)
                if (
                    timestamps[index + AUTH_FAILURE_THRESHOLD - 1] - timestamps[index]
                ).total_seconds() <= WINDOW_SECONDS
            ),
            [],
        )
        if not matching_window:
            continue
        findings.append({
            "signal": "repeated_authentication_failures",
            "priority": "high" if len(timestamps) >= 10 else "moderate",
            "source_ip": source,
            "target_ip": target,
            "event_count": len(matching_window),
            "window_seconds": round((matching_window[-1] - matching_window[0]).total_seconds(), 2),
            "evidence": [
                f"{len(timestamps)} authentication-failure records were supplied "
                f"for source {source} and target {target or 'unspecified'}."
            ],
            "recommended_review": (
                "Check the account and service audit trail, verify whether the activity "
                "is expected, and follow the organisation's approved account-protection process."
            ),
        })

    for source, attempts in attempts_by_source.items():
        if len(attempts) < PORT_DIVERSITY_THRESHOLD:
            continue
        for target in sorted({item["target_ip"] for item in attempts if item["target_ip"]}):
            subset = [item for item in attempts if item["target_ip"] == target]
            ports = sorted({item["destination_port"] for item in subset if item["destination_port"]})
            if len(ports) >= PORT_DIVERSITY_THRESHOLD:
                findings.append({
                    "signal": "port_scan_like_connection_pattern",
                    "priority": "moderate",
                    "source_ip": source,
                    "target_ip": target,
                    "event_count": len(subset),
                    "distinct_destination_ports": ports,
                    "evidence": [
                        f"Source {source} has {len(ports)} distinct destination ports "
                        f"recorded against {target}."
                    ],
                    "recommended_review": (
                        "Verify the source host's authorised scanning or administration "
                        "activity and compare the timestamps with approved change records."
                    ),
                })
        targets = sorted({item["target_ip"] for item in attempts if item["target_ip"]})
        if len(targets) >= TARGET_DIVERSITY_THRESHOLD:
            findings.append({
                "signal": "broad_target_connection_pattern",
                "priority": "moderate",
                "source_ip": source,
                "target_ip": None,
                "event_count": len(attempts),
                "distinct_targets": targets,
                "evidence": [
                    f"Source {source} has connection-attempt records for "
                    f"{len(targets)} distinct targets."
                ],
                "recommended_review": (
                    "Confirm whether the source is an approved monitoring, discovery, "
                    "or administration system."
                ),
            })

    findings.sort(key=lambda item: (item["priority"] != "high", item["signal"], item["source_ip"]))
    return {
        "available": True,
        "events_analysed": len(normalised),
        "findings": findings,
        "finding_count": len(findings),
        "thresholds": {
            "authentication_failures": AUTH_FAILURE_THRESHOLD,
            "authentication_window_seconds": WINDOW_SECONDS,
            "distinct_ports": PORT_DIVERSITY_THRESHOLD,
            "distinct_targets": TARGET_DIVERSITY_THRESHOLD,
        },
        "method": (
            "Deterministic grouping of supplied structured event records. Events are grouped "
            "by source and target; connection-pattern diversity is measured across the supplied "
            "batch. No packet capture or live network probing is performed."
        ),
        "limitations": [
            "The quality and completeness of findings depend on the supplied event records.",
            "A pattern indicator is not proof of an attack, successful access, or malicious intent.",
            "Approved scanners, monitoring systems, NAT, and shared proxies can produce similar patterns.",
            "This endpoint does not ingest operating-system logs automatically or retain submitted records.",
            "No account is locked, host is blocked, or network setting is changed.",
        ],
        "attack_confirmed": False,
    }
