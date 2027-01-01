"""Passive analysis of supplied, structured security event records."""

from collections import defaultdict
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

AUTH_FAILURE_THRESHOLD = 5
PORT_DIVERSITY_THRESHOLD = 8
TARGET_DIVERSITY_THRESHOLD = 8
CONNECTION_BURST_THRESHOLD = 10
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


def _peak_window(
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return the largest chronological event subset within the configured window."""
    best: list[dict[str, Any]] = []
    left = 0
    for right, event in enumerate(events):
        while (
            event["timestamp"] - events[left]["timestamp"]
        ).total_seconds() > WINDOW_SECONDS:
            left += 1
        candidate = events[left:right + 1]
        if len(candidate) > len(best):
            best = candidate
    return best


def analyse_security_events(events: list[dict[str, Any]]) -> dict[str, object]:
    """Detect repeated failures and time-bounded connection patterns in supplied data."""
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
    findings: list[dict[str, object]] = []
    auth_groups: dict[tuple[str, str | None], list[dict[str, Any]]] = defaultdict(list)
    attempts_by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in normalised:
        if event["event_type"] == "authentication_failure":
            auth_groups[(event["source_ip"], event["target_ip"])].append(event)
        else:
            attempts_by_source[event["source_ip"]].append(event)

    for (source, target), source_events in auth_groups.items():
        matching_window = _peak_window(source_events)
        if len(matching_window) < AUTH_FAILURE_THRESHOLD:
            continue
        findings.append({
            "signal": "repeated_authentication_failures",
            "priority": "high" if len(matching_window) >= 10 else "moderate",
            "source_ip": source,
            "target_ip": target,
            "event_count": len(matching_window),
            "window_seconds": round(
                (
                    matching_window[-1]["timestamp"]
                    - matching_window[0]["timestamp"]
                ).total_seconds(),
                2,
            ),
            "confidence": "moderate" if len(matching_window) >= 10 else "low",
            "confidence_basis": (
                "Repeated records in one time window; source log completeness and "
                "authentication outcome are not independently verified."
            ),
            "benign_explanations": [
                "Mistyped credentials or a user repeatedly retrying.",
                "Approved identity-provider, health-check, or monitoring activity.",
            ],
            "evidence": [
                f"{len(matching_window)} authentication-failure records were supplied "
                f"for source {source} and target {target or 'unspecified'}."
            ],
            "recommended_review": (
                "Check the account and service audit trail, verify whether the activity "
                "is expected, and follow the organisation's approved account-protection process."
            ),
        })

    for source, attempts in attempts_by_source.items():
        by_target: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for event in attempts:
            if event["target_ip"]:
                by_target[event["target_ip"]].append(event)

        for target, target_events in by_target.items():
            target_events.sort(key=lambda item: item["timestamp"])
            window = _peak_window(target_events)
            ports = sorted({
                item["destination_port"]
                for item in window
                if item["destination_port"] is not None
            })
            if len(ports) >= PORT_DIVERSITY_THRESHOLD:
                findings.append({
                    "signal": "port_scan_like_connection_pattern",
                    "priority": "moderate",
                    "source_ip": source,
                    "target_ip": target,
                    "event_count": len(window),
                    "distinct_destination_ports": ports,
                    "window_seconds": round(
                        (window[-1]["timestamp"] - window[0]["timestamp"]).total_seconds(),
                        2,
                    ),
                    "confidence": "moderate",
                    "confidence_basis": (
                        "Distinct destination ports were observed in one bounded window; "
                        "connection outcomes and operator intent are unknown."
                    ),
                    "benign_explanations": [
                        "Approved vulnerability assessment or inventory scanning.",
                        "Service discovery or administrative troubleshooting.",
                    ],
                    "evidence": [
                        f"Source {source} has attempts to {len(ports)} distinct ports "
                        f"on {target} within a 60-second window."
                    ],
                    "recommended_review": (
                        "Verify whether the source is an approved scanner or administration "
                        "system and compare with authorised change records."
                    ),
                })

        target_window = _peak_window(attempts)
        targets = sorted({
            item["target_ip"]
            for item in target_window
            if item["target_ip"] is not None
        })
        if len(targets) >= TARGET_DIVERSITY_THRESHOLD:
            findings.append({
                "signal": "broad_target_connection_pattern",
                "priority": "moderate",
                "source_ip": source,
                "target_ip": None,
                "event_count": len(target_window),
                "distinct_targets": targets,
                "window_seconds": round(
                    (
                        target_window[-1]["timestamp"]
                        - target_window[0]["timestamp"]
                    ).total_seconds(),
                    2,
                ),
                "confidence": "moderate",
                "confidence_basis": (
                    "Multiple targets were observed in one bounded window; asset ownership "
                    "and approved monitoring scope are not available."
                ),
                "benign_explanations": [
                    "Approved network inventory or monitoring.",
                    "A management system checking multiple known endpoints.",
                ],
                "evidence": [
                    f"Source {source} has attempts to {len(targets)} distinct targets "
                    "within a 60-second window."
                ],
                "recommended_review": (
                    "Confirm whether the source is an approved monitoring, discovery, "
                    "or administration system."
                ),
            })

        burst_groups: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
        for event in attempts:
            if event["target_ip"] and event["destination_port"] is not None:
                burst_groups[(event["target_ip"], event["destination_port"])].append(event)
        for (target, port), port_events in burst_groups.items():
            window = _peak_window(port_events)
            if len(window) < CONNECTION_BURST_THRESHOLD:
                continue
            findings.append({
                "signal": "repeated_connection_attempt_burst",
                "priority": "moderate",
                "source_ip": source,
                "target_ip": target,
                "destination_port": port,
                "event_count": len(window),
                "window_seconds": round(
                    (window[-1]["timestamp"] - window[0]["timestamp"]).total_seconds(),
                    2,
                ),
                "confidence": "low",
                "confidence_basis": (
                    "Repeated attempts to one destination can arise from normal client "
                    "retries; no successful connection or service state is verified."
                ),
                "benign_explanations": [
                    "Client retry behaviour after a timeout or temporary outage.",
                    "Approved availability monitoring or application reconnect logic.",
                ],
                "evidence": [
                    f"{len(window)} connection attempts from {source} to {target}:{port} "
                    "were recorded within a 60-second window."
                ],
                "recommended_review": (
                    "Check service availability, client retry behaviour, and approved "
                    "monitoring activity before treating the pattern as hostile."
                ),
            })

    findings.sort(
        key=lambda item: (
            item["priority"] != "high",
            item["signal"],
            str(item.get("source_ip", "")),
        )
    )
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
            "connection_attempt_burst": CONNECTION_BURST_THRESHOLD,
            "connection_window_seconds": WINDOW_SECONDS,
        },
        "method": (
            "Deterministic rolling-window analysis of supplied structured event records. "
            "Authentication failures, distinct destination ports, distinct targets, and "
            "repeated destination attempts are grouped by source. No packet capture or "
            "live network probing is performed."
        ),
        "limitations": [
            "The quality and completeness of findings depend on the supplied event records.",
            (
                "A pattern indicator is not proof of an attack, successful access, "
                "or malicious intent."
            ),
            (
                "Approved scanners, monitoring systems, NAT, shared proxies, and "
                "client retries can produce similar patterns."
            ),
            (
                "This endpoint does not ingest operating-system logs automatically "
                "or retain submitted records."
            ),
            "No account is locked, host is blocked, or network setting is changed.",
        ],
        "attack_confirmed": False,
    }
