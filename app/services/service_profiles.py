"""Heuristic service exposure profiles from observed TCP ports."""

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

SERVICE_PORTS = {
    21: ("FTP", "file_transfer", "review"),
    22: ("SSH", "remote_administration", "informational"),
    23: ("Telnet", "remote_administration", "review"),
    25: ("SMTP", "mail", "informational"),
    53: ("DNS", "name_resolution", "informational"),
    80: ("HTTP", "web", "informational"),
    110: ("POP3", "mail", "informational"),
    139: ("NetBIOS", "file_sharing", "review"),
    143: ("IMAP", "mail", "informational"),
    443: ("HTTPS", "web", "informational"),
    445: ("SMB", "file_sharing", "review"),
    3306: ("MySQL", "database", "review"),
    3389: ("RDP", "remote_administration", "review"),
    5432: ("PostgreSQL", "database", "review"),
    5900: ("VNC", "remote_administration", "review"),
    8080: ("Alternate HTTP", "web", "informational"),
}


def classify_service_profiles(hosts: list[dict[str, Any]]) -> dict[str, object]:
    """Map observed TCP ports to possible services without claiming identification."""
    profiles = []
    for host in hosts:
        observed_ports = sorted(set(host.get("open_ports", [])))
        services = []
        unknown_ports = []
        for port in observed_ports:
            service = SERVICE_PORTS.get(port)
            if service is None:
                unknown_ports.append(port)
                continue
            name, category, review = service
            services.append(
                {
                    "port": port,
                    "protocol": "TCP",
                    "possible_service": name,
                    "category": category,
                    "review_level": review,
                    "confidence": "low",
                }
            )
        profiles.append(
            {
                "ip_address": host.get("ip_address", "unknown"),
                "observed_ports": observed_ports,
                "possible_services": services,
                "unclassified_ports": unknown_ports,
                "classification_scope": "TCP port-based heuristic only",
            }
        )
    profiles.sort(key=lambda item: str(item["ip_address"]))
    return {
        "profiles": profiles,
        "count": len(profiles),
        "limitations": [
            "Port mappings suggest common services; they do not identify the actual service.",
            "Services may use non-standard ports or share the same port.",
            "No banners, payloads, service versions, or operating systems are collected.",
            "A service label does not prove a vulnerability or compromise.",
        ],
    }


def get_latest_service_profiles(
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Build profiles from observations in the latest completed discovery scan."""
    path = Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))
    if not path.exists():
        return {
            "available": False,
            "message": "No authorised discovery scan is recorded yet.",
            "profiles": [],
            "count": 0,
        }

    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        scan = connection.execute(
            "SELECT id, timestamp, subnet FROM discovery_scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if scan is None:
            return {
                "available": False,
                "message": "No authorised discovery scan is recorded yet.",
                "profiles": [],
                "count": 0,
            }
        rows = connection.execute(
            "SELECT ip_address, open_ports_json FROM discovery_observations "
            "WHERE scan_id = ? ORDER BY ip_address",
            (scan["id"],),
        ).fetchall()

    result = classify_service_profiles(
        [
            {
                "ip_address": row["ip_address"],
                "open_ports": json.loads(row["open_ports_json"]),
            }
            for row in rows
        ]
    )
    return {
        "available": True,
        "scan_id": scan["id"],
        "timestamp": scan["timestamp"],
        "subnet": scan["subnet"],
        **result,
    }
