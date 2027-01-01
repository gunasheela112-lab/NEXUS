"""Detect noteworthy network changes between saved monitoring snapshots."""

from collections.abc import Mapping

COUNTERS = ("bytes_sent", "bytes_received", "packets_sent", "packets_received")


def detect_network_events(
    snapshots: list[dict[str, object]],
) -> dict[str, object]:
    """Return simple, explainable events from the two newest snapshots."""
    if len(snapshots) < 2:
        return {
            "available": False,
            "message": "At least two network snapshots are required for event detection.",
            "events": [],
        }

    previous, current = snapshots[1], snapshots[0]
    old_items = previous.get("interfaces", [])
    new_items = current.get("interfaces", [])
    old_interfaces = {
        item["name"]: item
        for item in old_items
        if isinstance(item, Mapping) and isinstance(item.get("name"), str)
    }
    new_interfaces = {
        item["name"]: item
        for item in new_items
        if isinstance(item, Mapping) and isinstance(item.get("name"), str)
    }

    events: list[dict[str, object]] = []

    for name in sorted(new_interfaces.keys() - old_interfaces.keys()):
        events.append({
            "type": "interface_added",
            "severity": "info",
            "interface": name,
            "message": f"New network interface detected: {name}.",
        })

    for name in sorted(old_interfaces.keys() - new_interfaces.keys()):
        events.append({
            "type": "interface_removed",
            "severity": "warning",
            "interface": name,
            "message": f"Previously observed network interface is missing: {name}.",
        })

    for name in sorted(old_interfaces.keys() & new_interfaces.keys()):
        old_interface = old_interfaces[name]
        new_interface = new_interfaces[name]
        old_up = old_interface.get("is_up")
        new_up = new_interface.get("is_up")

        if isinstance(old_up, bool) and isinstance(new_up, bool) and old_up != new_up:
            events.append({
                "type": "interface_status_changed",
                "severity": "warning" if not new_up else "info",
                "interface": name,
                "message": f"Interface {name} changed from "
                f"{'UP' if old_up else 'DOWN'} to {'UP' if new_up else 'DOWN'}.",
            })

        old_traffic = old_interface.get("traffic", {})
        new_traffic = new_interface.get("traffic", {})
        if not isinstance(old_traffic, Mapping) or not isinstance(new_traffic, Mapping):
            continue

        for counter in COUNTERS:
            old_value = old_traffic.get(counter)
            new_value = new_traffic.get(counter)
            if (
                isinstance(old_value, int)
                and not isinstance(old_value, bool)
                and isinstance(new_value, int)
                and not isinstance(new_value, bool)
                and new_value < old_value
            ):
                events.append({
                    "type": "counter_reset",
                    "severity": "info",
                    "interface": name,
                    "counter": counter,
                    "message": (
                        f"{counter} counter reset on {name}; "
                        "no negative traffic delta was assumed."
                    ),
                })

    return {
        "available": True,
        "from_snapshot_id": previous.get("id"),
        "to_snapshot_id": current.get("id"),
        "events": events,
        "count": len(events),
    }
