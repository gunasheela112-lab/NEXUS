"""Historical records for authorised LAN discovery observations."""

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def record_discovery_observation(
    result: dict[str, Any],
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Persist one completed discovery result without storing packet contents."""
    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS discovery_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                subnet TEXT NOT NULL,
                hosts_checked INTEGER NOT NULL
            )"""
        )
        connection.execute(
            """CREATE TABLE IF NOT EXISTS discovery_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                ip_address TEXT NOT NULL,
                open_ports_json TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES discovery_scans(id)
            )"""
        )
        cursor = connection.execute(
            "INSERT INTO discovery_scans (timestamp, subnet, hosts_checked) VALUES (?, ?, ?)",
            (timestamp, result["subnet"], result["hosts_checked"]),
        )
        scan_id = cursor.lastrowid
        for host in result["hosts"]:
            connection.execute(
                """INSERT INTO discovery_observations
                (scan_id, ip_address, open_ports_json) VALUES (?, ?, ?)""",
                (scan_id, host["ip_address"], json.dumps(sorted(host["open_ports"]))),
            )
    return {"scan_id": scan_id, "timestamp": timestamp, "count": len(result["hosts"])}


def get_discovery_history(db_path: str | Path | None = None) -> dict[str, object]:
    """Summarise first/last sightings for IPs observed by authorised scans."""
    path = _database_path(db_path)
    if not path.exists():
        return {"latest_scan_id": None, "scans": [], "hosts": [], "count": 0}
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        scans = connection.execute(
            "SELECT id, timestamp, subnet, hosts_checked "
            "FROM discovery_scans ORDER BY id DESC LIMIT 20"
        ).fetchall()
        rows = connection.execute(
            """SELECT o.ip_address, o.open_ports_json, s.id AS scan_id, s.timestamp, s.subnet
            FROM discovery_observations o JOIN discovery_scans s ON s.id = o.scan_id
            ORDER BY s.id ASC, o.id ASC"""
        ).fetchall()
    if not scans:
        return {"latest_scan_id": None, "scans": [], "hosts": [], "count": 0}
    latest_id = scans[0]["id"]
    hosts: dict[str, dict[str, object]] = {}
    for row in rows:
        item = hosts.get(row["ip_address"])
        ports = json.loads(row["open_ports_json"])
        if item is None:
            item = {
                "ip_address": row["ip_address"],
                "subnets": [],
                "open_ports": [],
                "first_seen": row["timestamp"],
                "last_seen": row["timestamp"],
                "last_scan_id": row["scan_id"],
            }
            hosts[row["ip_address"]] = item
        item["last_seen"] = row["timestamp"]
        item["last_scan_id"] = row["scan_id"]
        item["subnets"] = list(dict.fromkeys(item["subnets"] + [row["subnet"]]))
        item["open_ports"] = sorted(set(item["open_ports"]) | set(ports))
    host_list = []
    for item in hosts.values():
        item["present_in_latest_scan"] = item["last_scan_id"] == latest_id
        item.pop("last_scan_id")
        host_list.append(item)
    host_list.sort(key=lambda item: item["ip_address"])
    return {
        "latest_scan_id": latest_id,
        "scans": [dict(row) for row in scans],
        "hosts": host_list,
        "count": len(host_list),
    }
