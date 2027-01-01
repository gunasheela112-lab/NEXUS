"""DNS query history and domain threat-intelligence matching."""

import ipaddress
import json
import math
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.threat_intelligence import get_threat_indicators

DNS_BEHAVIOUR_WINDOW_SECONDS = 60
LONG_LABEL_MIN_LENGTH = 40
HIGH_ENTROPY_MIN_BITS = 3.5
TXT_BURST_MINIMUM = 10


def _path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _domain(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("DNS query name must be a non-empty domain.")
    candidate = value.strip().rstrip(".").lower()
    try:
        candidate = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("DNS query name is not valid IDNA.") from exc
    labels = candidate.split(".")
    if len(candidate) > 253 or any(
        not label or len(label) > 63 or not label[0].isalnum()
        or not label[-1].isalnum()
        or any(not (char.isalnum() or char == "-") for char in label)
        for label in labels
    ):
        raise ValueError("DNS query name must be a valid hostname.")
    return candidate


def _timestamp(value: Any) -> str:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("DNS event timestamp must be ISO 8601.") from exc
    else:
        raise ValueError("DNS event timestamp must be ISO 8601.")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat()


def _ensure(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS dns_query_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            query_name TEXT NOT NULL,
            query_type TEXT NOT NULL,
            response_code TEXT NOT NULL,
            resolver_ip TEXT,
            response_ips_json TEXT NOT NULL,
            queried_at TEXT NOT NULL,
            source TEXT NOT NULL
        )"""
    )


def record_dns_query_events(
    events: list[dict[str, Any]],
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Validate and persist a bounded batch of DNS metadata, without packet payloads."""
    if not isinstance(events, list) or not events or len(events) > 500:
        raise ValueError("Provide between 1 and 500 DNS query events.")
    path = _path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    stored = []
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        for event in events:
            if not isinstance(event, dict):
                raise ValueError("Each DNS event must be an object.")
            name = _domain(event.get("query_name"))
            query_type = event.get("query_type", "A")
            if not isinstance(query_type, str) or query_type.upper() not in {
                "A", "AAAA", "CNAME", "MX", "NS", "TXT", "PTR", "SRV"
            }:
                raise ValueError("Unsupported DNS query type.")
            response_code = event.get("response_code", "NOERROR")
            if response_code not in {"NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT"}:
                raise ValueError("Unsupported DNS response code.")
            resolver = event.get("resolver_ip")
            if resolver is not None:
                try:
                    resolver = str(ipaddress.ip_address(str(resolver)))
                except ValueError as exc:
                    raise ValueError("resolver_ip must be a valid IP address.") from exc
            response_ips = event.get("response_ips", [])
            if not isinstance(response_ips, list) or len(response_ips) > 32:
                raise ValueError("response_ips must be a list of at most 32 IP addresses.")
            try:
                response_ips = [str(ipaddress.ip_address(str(value))) for value in response_ips]
            except ValueError as exc:
                raise ValueError("Each response address must be a valid IP.") from exc
            queried_at = _timestamp(event.get("queried_at"))
            source = event.get("source", "manual_import")
            if not isinstance(source, str) or not source.strip() or len(source) > 100:
                raise ValueError("source must contain 1 to 100 characters.")
            connection.execute(
                """INSERT INTO dns_query_events
                (query_name, query_type, response_code, resolver_ip,
                 response_ips_json, queried_at, source)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (name, query_type.upper(), response_code, resolver,
                 json.dumps(response_ips), queried_at, source.strip()),
            )
            stored.append({
                "query_name": name,
                "query_type": query_type.upper(),
                "response_code": response_code,
                "queried_at": queried_at,
            })
    return {"stored_count": len(stored), "events": stored}


def get_dns_query_history(
    limit: int = 100,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Return recent DNS query metadata without packet contents."""
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500.")
    path = _path(db_path)
    if not path.exists():
        return {"events": [], "count": 0}
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='dns_query_events'"
        ).fetchone()
        if tables is None:
            return {"events": [], "count": 0}
        rows = connection.execute(
            "SELECT * FROM dns_query_events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    events = [{
        "id": row["id"],
        "query_name": row["query_name"],
        "query_type": row["query_type"],
        "response_code": row["response_code"],
        "resolver_ip": row["resolver_ip"],
        "response_ips": json.loads(row["response_ips_json"]),
        "queried_at": row["queried_at"],
        "source": row["source"],
    } for row in rows]
    return {"events": events, "count": len(events)}


def _shannon_entropy(value: str) -> float:
    """Return character-distribution entropy in bits per character."""
    if not value:
        return 0.0
    counts = {character: value.count(character) for character in set(value)}
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def analyse_dns_intelligence(
    db_path: str | Path | None = None,
    limit: int = 500,
) -> dict[str, object]:
    """Match observed DNS names to active domain indicators and summarise DNS errors."""
    history = get_dns_query_history(limit=limit, db_path=db_path)
    indicators = {
        item["indicator_value"]: item
        for item in get_threat_indicators(db_path)["indicators"]
        if item["indicator_type"] == "domain"
    }
    findings = []
    for event in history["events"]:
        indicator = indicators.get(event["query_name"])
        if indicator:
            findings.append({
                "signal": "dns_domain_threat_indicator_match",
                "query_name": event["query_name"],
                "indicator_source": indicator["source"],
                "confidence": indicator["confidence"],
                "tags": indicator["tags"],
                "reference_url": indicator["reference_url"],
                "observed_at": event["queried_at"],
                "review_required": True,
                "attack_confirmed": False,
            })
    # Analyse timestamped behaviour in bounded 60-second windows rather than
    # treating unrelated events across the entire history as a burst.
    window_seconds = 60
    domain_events: dict[str, list[datetime]] = {}
    nxdomain_events: dict[str, list[datetime]] = {}
    resolver_errors: dict[str, list[datetime]] = {}
    txt_queries: dict[str, list[datetime]] = {}
    for event in history["events"]:
        timestamp = datetime.fromisoformat(_timestamp(event["queried_at"]))
        domain_events.setdefault(event["query_name"], []).append(timestamp)
        if event["query_type"] == "TXT":
            txt_queries.setdefault(event["query_name"], []).append(timestamp)
        if event["response_code"] == "NXDOMAIN":
            nxdomain_events.setdefault(event["query_name"], []).append(timestamp)
        if event["response_code"] in {"SERVFAIL", "REFUSED", "TIMEOUT"}:
            resolver = event.get("resolver_ip") or "unspecified"
            resolver_errors.setdefault(resolver, []).append(timestamp)

    def peak_window(values: list[datetime]) -> tuple[int, datetime, datetime]:
        ordered = sorted(values)
        left = 0
        best = (0, ordered[0], ordered[0])
        for right, current in enumerate(ordered):
            while (current - ordered[left]).total_seconds() > window_seconds:
                left += 1
            count = right - left + 1
            if count > best[0]:
                best = (count, ordered[left], current)
        return best

    for event in history["events"]:
        labels = event["query_name"].split(".")
        unusual_labels = [
            label for label in labels
            if len(label) >= LONG_LABEL_MIN_LENGTH
            and _shannon_entropy(label) >= HIGH_ENTROPY_MIN_BITS
        ]
        if unusual_labels:
            findings.append({
                "signal": "long_high_entropy_dns_label",
                "query_name": event["query_name"],
                "label_length": max(len(label) for label in unusual_labels),
                "label_entropy_bits": round(
                    max(_shannon_entropy(label) for label in unusual_labels), 2
                ),
                "observed_at": event["queried_at"],
                "priority": "review",
                "review_required": True,
                "attack_confirmed": False,
                "evidence": [
                    "A DNS label is unusually long and has high character diversity."
                ],
            })

    for name, timestamps in txt_queries.items():
        count, first, last = peak_window(timestamps)
        if count >= TXT_BURST_MINIMUM:
            findings.append({
                "signal": "dns_txt_query_burst",
                "query_name": name,
                "event_count": count,
                "window_seconds": round((last - first).total_seconds(), 2),
                "priority": "review",
                "review_required": True,
                "attack_confirmed": False,
                "evidence": [
                    f"{count} TXT queries for {name} were recorded within a "
                    "60-second window."
                ],
            })

    for name, timestamps in domain_events.items():
        count, first, last = peak_window(timestamps)
        if count >= 20:
            findings.append({
                "signal": "high_dns_query_rate",
                "query_name": name,
                "event_count": count,
                "window_seconds": round((last - first).total_seconds(), 2),
                "priority": "informational",
                "review_required": True,
                "attack_confirmed": False,
                "evidence": [
                    f"{count} queries for {name} were recorded within a 60-second window."
                ],
            })

    for name, timestamps in nxdomain_events.items():
        count, first, last = peak_window(timestamps)
        if count >= 5:
            findings.append({
                "signal": "repeated_dns_nxdomain_responses",
                "query_name": name,
                "event_count": count,
                "window_seconds": round((last - first).total_seconds(), 2),
                "priority": "informational",
                "review_required": True,
                "attack_confirmed": False,
                "evidence": [
                    f"{count} NXDOMAIN responses for {name} were recorded "
                    "within a 60-second window."
                ],
            })

    for resolver, timestamps in resolver_errors.items():
        count, first, last = peak_window(timestamps)
        if count >= 5:
            findings.append({
                "signal": "dns_resolver_error_burst",
                "resolver_ip": resolver,
                "event_count": count,
                "window_seconds": round((last - first).total_seconds(), 2),
                "priority": "warning",
                "review_required": True,
                "attack_confirmed": False,
                "evidence": [
                    f"{count} SERVFAIL, REFUSED, or TIMEOUT responses from resolver "
                    f"{resolver} were recorded within a 60-second window."
                ],
            })
    return {
        "events_analysed": history["count"],
        "active_domain_indicators": len(indicators),
        "findings": findings,
        "finding_count": len(findings),
        "method": "Local exact-domain matching and deterministic DNS response-code counts.",
        "limitations": [
            "Only DNS events explicitly imported by an operator are analysed; "
            "automatic DNS capture is not enabled.",
            "A domain indicator match does not prove a connection, compromise, "
            "or malicious intent.",
            "Repeated NXDOMAIN responses can be caused by mistyped names, software "
            "retries, or normal application behaviour.",
            "Long high-entropy labels and TXT bursts can be legitimate; these are "
            "heuristics, not proof of DNS tunnelling or malware.",
            "No DNS packet payloads are stored and no query is sent to an "
            "external reputation provider.",
        ],
        "attack_confirmed": False,
    }
