"""Historical observations for locally detected network interfaces."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _database_path(db_path: str | Path | None = None) -> Path:
    """Use the same SQLite database as network snapshot history."""
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def record_inventory_observation(
    interfaces: list[dict[str, Any]],
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Record one inventory scan and the interfaces visible in that scan."""
    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).isoformat()

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS inventory_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS inventory_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                identity TEXT NOT NULL,
                interface TEXT NOT NULL,
                mac_address TEXT,
                ip_addresses_json TEXT NOT NULL,
                status TEXT NOT NULL,
                speed_mbps INTEGER NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES inventory_scans(id)
            )
            """
        )
        cursor = connection.execute(
            "INSERT INTO inventory_scans (timestamp) VALUES (?)",
            (timestamp,),
        )
        scan_id = cursor.lastrowid

        for interface in interfaces:
            name = interface.get("name")
            if not isinstance(name, str):
                continue
            mac_address = interface.get("mac_address")
            identity = mac_address or f"interface:{name}"
            ip_addresses = [
                address["address"]
                for address in interface.get("addresses", [])
                if isinstance(address, dict)
                and isinstance(address.get("address"), str)
                and address.get("family") in ("IPv4", "IPv6")
            ]
            connection.execute(
                """
                INSERT INTO inventory_observations
                (scan_id, identity, interface, mac_address, ip_addresses_json, status, speed_mbps)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    identity,
                    name,
                    mac_address,
                    json.dumps(ip_addresses),
                    "up" if interface.get("is_up") else "down",
                    interface.get("speed_mbps", 0),
                ),
            )

    return {"scan_id": scan_id, "timestamp": timestamp, "count": len(interfaces)}


def get_inventory_history(
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Summarise first/last sightings and presence in the latest inventory scan."""
    path = _database_path(db_path)
    if not path.exists():
        return {"latest_scan_id": None, "devices": [], "count": 0}

    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        latest_scan = connection.execute(
            "SELECT id, timestamp FROM inventory_scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if latest_scan is None:
            return {"latest_scan_id": None, "devices": [], "count": 0}

        rows = connection.execute(
            """
            SELECT o.identity, o.interface, o.mac_address, o.ip_addresses_json,
                   o.status, o.speed_mbps, s.id AS scan_id, s.timestamp
            FROM inventory_observations AS o
            JOIN inventory_scans AS s ON s.id = o.scan_id
            ORDER BY s.id ASC, o.id ASC
            """
        ).fetchall()

    devices: dict[str, dict[str, object]] = {}
    for row in rows:
        identity = row["identity"]
        device = devices.get(identity)
        ip_addresses = json.loads(row["ip_addresses_json"])
        if device is None:
            device = {
                "identity": identity,
                "interface": row["interface"],
                "mac_address": row["mac_address"],
                "first_seen": row["timestamp"],
                "last_seen": row["timestamp"],
                "ip_addresses": [],
                "status": row["status"],
                "speed_mbps": row["speed_mbps"],
                "last_scan_id": row["scan_id"],
            }
            devices[identity] = device
        device["last_seen"] = row["timestamp"]
        device["interface"] = row["interface"]
        device["ip_addresses"] = list(dict.fromkeys(device["ip_addresses"] + ip_addresses))
        device["status"] = row["status"]
        device["speed_mbps"] = row["speed_mbps"]
        device["last_scan_id"] = row["scan_id"]

    results = []
    for device in devices.values():
        device["present"] = device["last_scan_id"] == latest_scan["id"]
        device.pop("last_scan_id")
        results.append(device)

    results.sort(key=lambda item: (not item["present"], item["identity"]))
    return {
        "latest_scan_id": latest_scan["id"],
        "latest_scan_timestamp": latest_scan["timestamp"],
        "devices": results,
        "count": len(results),
    }
