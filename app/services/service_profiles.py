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


def classify_device_roles(profiles: list[dict[str, Any]]) -> dict[str, object]:
    """Infer cautious possible host roles from heuristic service categories."""
    role_labels = {
        "web": "possible_web_host",
        "file_sharing": "possible_file_sharing_host",
        "file_transfer": "possible_file_transfer_host",
        "remote_administration": "possible_remote_access_endpoint",
        "database": "possible_database_host",
        "mail": "possible_mail_host",
        "name_resolution": "possible_name_service_host",
    }
    classified = []
    for profile in profiles:
        categories = sorted(
            {
                str(service.get("category"))
                for service in profile.get("possible_services", [])
                if service.get("category") in role_labels
            }
        )
        roles = [role_labels[category] for category in categories]
        if not roles:
            role = "unknown_host"
            explanation = "No recognised service category was observed on the selected TCP ports."
        elif len(roles) == 1:
            role = roles[0]
            explanation = (
                "This is a tentative role suggestion based only on a recognised TCP port."
            )
        else:
            role = "mixed_service_host"
            explanation = (
                "Multiple service categories were suggested by observed TCP ports; "
                "the host may serve more than one purpose."
            )
        classified.append(
            {
                "ip_address": profile.get("ip_address", "unknown"),
                "possible_role": role,
                "service_categories": categories,
                "supporting_services": [
                    service.get("possible_service")
                    for service in profile.get("possible_services", [])
                ],
                "confidence": "low",
                "explanation": explanation,
            }
        )
    classified.sort(key=lambda item: str(item["ip_address"]))
    return {
        "roles": classified,
        "count": len(classified),
        "limitations": [
            "Roles are tentative hints inferred from common TCP port mappings.",
            "A host may run services on non-standard ports or provide several functions.",
            "Port responses cannot identify physical device type, ownership, or operating system.",
            "Verify the host with an administrator or trusted asset inventory before acting.",
        ],
    }


def get_latest_device_roles(
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Return tentative roles for hosts in the latest completed discovery scan."""
    service_result = get_latest_service_profiles(db_path)
    if not service_result.get("available", False):
        return {
            "available": False,
            "message": service_result.get(
                "message", "No authorised discovery scan is recorded yet."
            ),
            "roles": [],
            "count": 0,
        }
    role_result = classify_device_roles(service_result["profiles"])
    return {
        "available": True,
        "scan_id": service_result["scan_id"],
        "timestamp": service_result["timestamp"],
        "subnet": service_result["subnet"],
        **role_result,
    }
