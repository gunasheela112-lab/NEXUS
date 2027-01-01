"""Compare network traffic counters between saved snapshots."""

from collections.abc import Mapping

TRAFFIC_COUNTERS = (
    "bytes_sent",
    "bytes_received",
    "packets_sent",
    "packets_received",
)


def compare_network_snapshots(
    snapshots: list[dict[str, object]],
) -> dict[str, object]:
    """Calculate per-interface traffic deltas from the two newest snapshots."""
    if len(snapshots) < 2:
        return {
            "available": False,
            "message": "At least two network snapshots are required for comparison.",
            "interfaces": [],
        }

    previous, current = snapshots[1], snapshots[0]
    previous_interfaces = {
        interface["name"]: interface
        for interface in previous["interfaces"]
        if isinstance(interface, Mapping) and isinstance(interface.get("name"), str)
    }

    comparisons: list[dict[str, object]] = []
    for interface in current["interfaces"]:
        if not isinstance(interface, Mapping) or not isinstance(interface.get("name"), str):
            continue

        name = interface["name"]
        old_interface = previous_interfaces.get(name)
        if old_interface is None:
            comparisons.append(
                {
                    "name": name,
                    "status": "new_interface",
                    "deltas": {counter: None for counter in TRAFFIC_COUNTERS},
                    "counter_resets": [],
                }
            )
            continue

        old_traffic = old_interface.get("traffic", {})
        new_traffic = interface.get("traffic", {})
        deltas: dict[str, int | None] = {}
        resets: list[str] = []

        for counter in TRAFFIC_COUNTERS:
            old_value = old_traffic.get(counter) if isinstance(old_traffic, Mapping) else None
            new_value = new_traffic.get(counter) if isinstance(new_traffic, Mapping) else None

            if (
                isinstance(old_value, int)
                and not isinstance(old_value, bool)
                and isinstance(new_value, int)
                and not isinstance(new_value, bool)
            ):
                if new_value >= old_value:
                    deltas[counter] = new_value - old_value
                else:
                    deltas[counter] = None
                    resets.append(counter)
            else:
                deltas[counter] = None

        comparisons.append(
            {
                "name": name,
                "status": "compared",
                "deltas": deltas,
                "counter_resets": resets,
            }
        )

    return {
        "available": True,
        "from_snapshot_id": previous["id"],
        "to_snapshot_id": current["id"],
        "from_timestamp": previous["timestamp"],
        "to_timestamp": current["timestamp"],
        "interfaces": comparisons,
    }
