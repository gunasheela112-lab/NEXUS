"""Trusted threat-indicator storage and matching against authorised LAN observations."""

# ruff: noqa: E501

import ipaddress
import json
import os
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _normalise_indicator(kind: str, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Indicator value must be a non-empty string.")
    value = value.strip()
    if kind == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("IP indicators must contain a valid IPv4 or IPv6 address.") from exc
        if not address.is_global:
            raise ValueError("Only globally routable IP indicators can be imported.")
        return str(address)
    if kind == "domain":
        candidate = value.rstrip(".").lower()
        try:
            candidate = candidate.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Domain indicator is not valid IDNA.") from exc
        if len(candidate) > 253 or not candidate or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in candidate.split(".")
        ):
            raise ValueError("Domain indicator must be a valid DNS hostname.")
        return candidate
    raise ValueError("Indicator type must be 'ip' or 'domain'.")


def _ensure(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS threat_indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            indicator_type TEXT NOT NULL,
            indicator_value TEXT NOT NULL,
            source TEXT NOT NULL,
            confidence INTEGER NOT NULL,
            first_seen TEXT,
            last_seen TEXT,
            expires_at TEXT,
            reference_url TEXT,
            tags_json TEXT NOT NULL,
            imported_at TEXT NOT NULL,
            UNIQUE(indicator_type, indicator_value, source)
        )"""
    )


def import_threat_indicators(
    indicators: list[dict[str, Any]],
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Validate and store a bounded batch of externally sourced indicators."""
    if not indicators or len(indicators) > 500:
        raise ValueError("Provide between 1 and 500 threat indicators.")
    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    imported_at = datetime.now(UTC).isoformat()
    imported = []
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        for item in indicators:
            kind = item.get("indicator_type")
            value = _normalise_indicator(kind, item.get("indicator_value"))
            source = item.get("source")
            if not isinstance(source, str) or not source.strip() or len(source) > 100:
                raise ValueError("Each indicator needs a source label of 1 to 100 characters.")
            confidence = item.get("confidence", 50)
            if not isinstance(confidence, int) or isinstance(confidence, bool) or not 0 <= confidence <= 100:
                raise ValueError("Confidence must be an integer between 0 and 100.")
            tags = item.get("tags", [])
            if not isinstance(tags, list) or len(tags) > 20 or any(
                not isinstance(tag, str) or not tag.strip() or len(tag) > 40 for tag in tags
            ):
                raise ValueError("Tags must be up to 20 non-empty strings of at most 40 characters.")
            reference = item.get("reference_url")
            if reference is not None:
                parsed = urlparse(reference) if isinstance(reference, str) else None
                if parsed is None or parsed.scheme != "https" or not parsed.netloc:
                    raise ValueError("Reference URLs must use HTTPS.")
            for date_field in ("first_seen", "last_seen", "expires_at"):
                date_value = item.get(date_field)
                if date_value is not None:
                    if not isinstance(date_value, str):
                        raise ValueError(f"{date_field} must be an ISO 8601 timestamp.")
                    try:
                        datetime.fromisoformat(date_value.replace("Z", "+00:00"))
                    except ValueError as exc:
                        raise ValueError(f"{date_field} must be an ISO 8601 timestamp.") from exc
            connection.execute(
                """INSERT INTO threat_indicators
                (indicator_type, indicator_value, source, confidence, first_seen, last_seen,
                 expires_at, reference_url, tags_json, imported_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(indicator_type, indicator_value, source) DO UPDATE SET
                confidence=excluded.confidence, first_seen=excluded.first_seen,
                last_seen=excluded.last_seen, expires_at=excluded.expires_at,
                reference_url=excluded.reference_url, tags_json=excluded.tags_json,
                imported_at=excluded.imported_at""",
                (
                    kind, value, source.strip(), confidence, item.get("first_seen"),
                    item.get("last_seen"), item.get("expires_at"), reference,
                    json.dumps(tags), imported_at,
                ),
            )
            imported.append({"indicator_type": kind, "indicator_value": value, "source": source.strip()})
    return {"imported_count": len(imported), "indicators": imported}


def get_threat_indicators(db_path: str | Path | None = None) -> dict[str, object]:
    """List current indicators without exposing expired records as active intelligence."""
    path = _database_path(db_path)
    if not path.exists():
        return {"indicators": [], "count": 0}
    now = datetime.now(UTC)
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        _ensure(connection)
        rows = connection.execute(
            "SELECT * FROM threat_indicators ORDER BY imported_at DESC, id DESC"
        ).fetchall()
    indicators = []
    for row in rows:
        expires = row["expires_at"]
        if expires:
            expiry = datetime.fromisoformat(expires.replace("Z", "+00:00"))
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            if expiry <= now:
                continue
        indicators.append({
            "id": row["id"],
            "indicator_type": row["indicator_type"],
            "indicator_value": row["indicator_value"],
            "source": row["source"],
            "confidence": row["confidence"],
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "expires_at": row["expires_at"],
            "reference_url": row["reference_url"],
            "tags": json.loads(row["tags_json"]),
            "imported_at": row["imported_at"],
        })
    return {"indicators": indicators, "count": len(indicators)}


def match_threat_indicators(
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Match active IP indicators against hosts in the latest authorised discovery scan."""
    indicator_data = get_threat_indicators(db_path)
    path = _database_path(db_path)
    if not path.exists():
        return {
            "available": False,
            "message": "No authorised discovery history is available for matching.",
            "matches": [],
            "count": 0,
        }
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='discovery_scans'"
        ).fetchone()
        if tables is None:
            return {
                "available": False,
                "message": "No authorised discovery history is available for matching.",
                "matches": [],
                "count": 0,
            }
        scan = connection.execute(
            "SELECT id, timestamp, subnet FROM discovery_scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if scan is None:
            return {
                "available": False,
                "message": "No authorised discovery scan is available for matching.",
                "matches": [],
                "count": 0,
            }
        hosts = connection.execute(
            "SELECT ip_address FROM discovery_observations WHERE scan_id = ?",
            (scan["id"],),
        ).fetchall()
    observed = {row["ip_address"] for row in hosts}
    matches = [
        {
            "observed_ip": indicator["indicator_value"],
            "indicator_type": indicator["indicator_type"],
            "source": indicator["source"],
            "confidence": indicator["confidence"],
            "tags": indicator["tags"],
            "reference_url": indicator["reference_url"],
            "discovery_scan_id": scan["id"],
            "observed_at": scan["timestamp"],
            "review_required": True,
            "attack_confirmed": False,
        }
        for indicator in indicator_data["indicators"]
        if indicator["indicator_type"] == "ip" and indicator["indicator_value"] in observed
    ]
    return {
        "available": True,
        "discovery_scan_id": scan["id"],
        "subnet": scan["subnet"],
        "indicators_checked": indicator_data["count"],
        "matches": matches,
        "count": len(matches),
        "limitations": [
            "Only IP indicators are matched; domain indicators are stored but no DNS query history is collected yet.",
            "A match does not prove communication with the indicator, compromise, or malicious activity.",
            "A shared, reassigned, or stale IP address can produce a false positive.",
            "Indicator quality and freshness depend on the external source and import process.",
            "No local IP addresses are sent to external services; matching is performed locally.",
        ],
        "attack_confirmed": False,
    }


def match_threat_indicators_against_events(
    events: list[dict[str, Any]],
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Match imported public IP indicators against supplied connection/authentication logs."""
    if not isinstance(events, list) or len(events) > 500:
        raise ValueError("Provide a list of no more than 500 security events.")
    indicators = {
        item["indicator_value"]: item
        for item in get_threat_indicators(db_path)["indicators"]
        if item["indicator_type"] == "ip"
    }
    matches = []
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError("Each event must be an object.")
        for field in ("source_ip", "target_ip"):
            value = event.get(field)
            if value is None:
                continue
            try:
                address = str(ipaddress.ip_address(str(value)))
            except ValueError as exc:
                raise ValueError(f"Event {index} contains an invalid {field}.") from exc
            indicator = indicators.get(address)
            if indicator:
                matches.append({
                    "event_index": index,
                    "matched_field": field,
                    "matched_ip": address,
                    "indicator_source": indicator["source"],
                    "confidence": indicator["confidence"],
                    "tags": indicator["tags"],
                    "reference_url": indicator["reference_url"],
                    "review_required": True,
                    "attack_confirmed": False,
                })
    return {
        "events_checked": len(events),
        "indicators_checked": len(indicators),
        "matches": matches,
        "count": len(matches),
        "method": "Exact IP comparison performed locally against supplied event records.",
        "limitations": [
            "A match indicates an address overlap, not proof of communication success or compromise.",
            "NAT, shared hosting, address reassignment, and stale indicators may cause false positives.",
            "Only active imported IP indicators are matched; domain indicators require DNS event history.",
            "Supplied event records are not retained and no local network data is sent to a feed provider.",
        ],
        "attack_confirmed": False,
    }
