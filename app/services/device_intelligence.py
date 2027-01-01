"""Local device identity and behaviour analysis from inventory history."""

import sqlite3
from pathlib import Path
from typing import Any

from app.services.inventory import _database_path


def build_device_intelligence(db_path: str | Path | None = None) -> dict[str, Any]:
    """Summarise device sightings and changes without external identifier lookups."""
    path = _database_path(db_path)
    if not path.exists():
        return {"available": False, "devices": [], "events": [], "count": 0}

    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        scans = connection.execute(
            "SELECT id, timestamp FROM inventory_scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if scans is None:
            return {"available": False, "devices": [], "events": [], "count": 0}
        rows = connection.execute(
            """
            SELECT o.identity, o.interface, o.mac_address, o.ip_addresses_json,
                   o.status, o.speed_mbps, s.id AS scan_id, s.timestamp
            FROM inventory_observations o
            JOIN inventory_scans s ON s.id = o.scan_id
            ORDER BY s.id, o.id
            """
        ).fetchall()

    history: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        history.setdefault(row["identity"], []).append(dict(row))

    devices = []
    events = []
    for identity, sightings in sorted(history.items()):
        first, latest = sightings[0], sightings[-1]
        mac = latest["mac_address"]
        mac_type = "unknown"
        if isinstance(mac, str):
            parts = mac.replace("-", ":").split(":")
            if len(parts) == 6:
                try:
                    first_octet = int(parts[0], 16)
                    mac_type = (
                        "locally_administered_or_randomised"
                        if first_octet & 2
                        else "universally_administered"
                    )
                except ValueError:
                    mac_type = "invalid_or_unrecognised"
        device_events = []
        previous = None
        for sighting in sightings:
            if previous is not None:
                changes = []
                if previous["ip_addresses_json"] != sighting["ip_addresses_json"]:
                    changes.append("ip_addresses_changed")
                if previous["status"] != sighting["status"]:
                    changes.append("interface_status_changed")
                if previous["speed_mbps"] != sighting["speed_mbps"]:
                    changes.append("reported_link_speed_changed")
                for change in changes:
                    event = {
                        "identity": identity,
                        "type": change,
                        "timestamp": sighting["timestamp"],
                        "previous_scan_id": previous["scan_id"],
                        "scan_id": sighting["scan_id"],
                    }
                    device_events.append(event)
                    events.append(event)
            previous = sighting
        device = {
            "identity": identity,
            "interface": latest["interface"],
            "mac_address": mac,
            "mac_address_type": mac_type,
            "vendor": "Not resolved: local OUI registry is not configured",
            "first_seen": first["timestamp"],
            "last_seen": latest["timestamp"],
            "present": latest["scan_id"] == scans["id"],
            "sightings": len(sightings),
            "behaviour_changes": device_events,
        }
        devices.append(device)

    return {
        "available": True,
        "latest_scan_id": scans["id"],
        "devices": devices,
        "events": events,
        "count": len(devices),
        "method": "Local inventory history; MAC address bit classification only.",
        "limitations": [
            "A MAC address can be randomised, changed, spoofed, or shared by virtual interfaces.",
            "MAC address type does not identify a manufacturer or prove device identity.",
            "Only recorded inventory scans are compared; missed scans can hide changes.",
            "No MAC addresses are sent to external lookup services.",
        ],
    }
