"""Historical interface traffic rates and congestion indicators."""

# ruff: noqa: E501

from datetime import datetime
from typing import Any

from app.services.traffic import TRAFFIC_COUNTERS


def analyse_traffic_intelligence(
    snapshots: list[dict[str, Any]],
    utilisation_warning_percent: float = 80.0,
) -> dict[str, object]:
    """Estimate interface throughput and identify counter-based review signals."""
    if not 1 <= utilisation_warning_percent <= 100:
        raise ValueError("Utilisation warning threshold must be between 1 and 100.")
    if len(snapshots) < 2:
        return {
            "available": False,
            "message": "At least two saved snapshots are required for traffic rates.",
            "interfaces": [],
            "findings": [],
        }

    previous, current = snapshots[1], snapshots[0]
    try:
        start = datetime.fromisoformat(str(previous["timestamp"]))
        end = datetime.fromisoformat(str(current["timestamp"]))
        elapsed = (end - start).total_seconds()
    except (KeyError, TypeError, ValueError):
        elapsed = 0.0
    if elapsed <= 0:
        return {
            "available": False,
            "message": "Snapshots must have valid, increasing timestamps.",
            "interfaces": [],
            "findings": [],
        }

    old_map = {
        item["name"]: item
        for item in previous.get("interfaces", [])
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }
    results = []
    findings = []
    for interface in current.get("interfaces", []):
        if not isinstance(interface, dict) or not isinstance(interface.get("name"), str):
            continue
        name = interface["name"]
        old = old_map.get(name)
        if old is None:
            continue
        old_traffic = old.get("traffic", {})
        new_traffic = interface.get("traffic", {})
        if not isinstance(old_traffic, dict) or not isinstance(new_traffic, dict):
            continue

        deltas: dict[str, int | None] = {}
        resets = []
        for counter in (*TRAFFIC_COUNTERS, "errors_in", "errors_out", "drops_in", "drops_out"):
            before, after = old_traffic.get(counter), new_traffic.get(counter)
            if (
                isinstance(before, int) and not isinstance(before, bool)
                and isinstance(after, int) and not isinstance(after, bool)
                and after >= before
            ):
                deltas[counter] = after - before
            else:
                deltas[counter] = None
                if isinstance(before, int) and isinstance(after, int) and after < before:
                    resets.append(counter)

        sent_rate = (
            round(deltas["bytes_sent"] * 8 / elapsed / 1_000_000, 3)
            if deltas["bytes_sent"] is not None else None
        )
        received_rate = (
            round(deltas["bytes_received"] * 8 / elapsed / 1_000_000, 3)
            if deltas["bytes_received"] is not None else None
        )
        speed = interface.get("speed_mbps")
        utilisation = None
        if isinstance(speed, (int, float)) and not isinstance(speed, bool) and speed > 0:
            valid_rates = [rate for rate in (sent_rate, received_rate) if rate is not None]
            if valid_rates:
                utilisation = round(max(valid_rates) / speed * 100, 2)

        signals = []
        if utilisation is not None and utilisation >= utilisation_warning_percent:
            signals.append("high_interface_utilisation")
        if any((deltas[key] or 0) > 0 for key in ("errors_in", "errors_out")):
            signals.append("interface_errors_increased")
        if any((deltas[key] or 0) > 0 for key in ("drops_in", "drops_out")):
            signals.append("interface_drops_increased")
        if resets:
            signals.append("counter_reset_or_unavailable")

        item = {
            "name": name,
            "is_up": interface.get("is_up"),
            "speed_mbps": speed,
            "elapsed_seconds": round(elapsed, 3),
            "sent_mbps": sent_rate,
            "received_mbps": received_rate,
            "utilisation_percent": utilisation,
            "deltas": deltas,
            "counter_resets": resets,
            "signals": signals,
        }
        results.append(item)
        for signal in signals:
            findings.append({
                "interface": name,
                "signal": signal,
                "evidence": {
                    "utilisation_percent": utilisation,
                    "counter_delta": deltas,
                    "counter_resets": resets,
                },
                "interpretation": (
                    "A counter-based indicator for human review; it does not establish congestion, "
                    "hardware failure, or malicious activity."
                ),
            })

    return {
        "available": True,
        "from_snapshot_id": previous.get("id"),
        "to_snapshot_id": current.get("id"),
        "elapsed_seconds": round(elapsed, 3),
        "utilisation_warning_percent": utilisation_warning_percent,
        "interfaces": results,
        "findings": findings,
        "limitations": [
            "Rates are estimated from operating-system interface counters between two saved snapshots.",
            "Utilisation is estimated only when the interface reports a positive link speed; virtual and wireless speeds may be unavailable or negotiated dynamically.",
            "A high utilisation indicator is not proof of congestion. Queue depth, link duplex, direction-specific capacity, and application demand are not measured.",
            (
                "Counter resets and interface changes can make rate estimates unavailable or "
                "incomplete."
            ),
            "No packet payload is captured and no network settings are modified.",
        ],
    }
