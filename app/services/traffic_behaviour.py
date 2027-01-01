"""Historical traffic behaviour baselines and explainable deviation signals."""

# ruff: noqa: E501

from collections import defaultdict
from statistics import median
from typing import Any

from app.services.traffic_intelligence import analyse_traffic_intelligence

MINIMUM_BASELINE_SAMPLES = 3


def analyse_traffic_behaviour(
    snapshots: list[dict[str, Any]],
    minimum_samples: int = MINIMUM_BASELINE_SAMPLES,
) -> dict[str, object]:
    """Compare the latest interface rates with earlier observed rate samples."""
    if not 2 <= minimum_samples <= 20:
        raise ValueError("Minimum samples must be between 2 and 20.")
    if len(snapshots) < minimum_samples + 2:
        return {
            "available": False,
            "message": (
                f"At least {minimum_samples + 2} snapshots are required "
                "to build a baseline and assess the latest interval."
            ),
            "minimum_baseline_samples": minimum_samples,
            "baseline_samples_available": max(0, len(snapshots) - 2),
            "interfaces": [],
        }

    samples_by_interface: dict[str, dict[str, list[float]]] = defaultdict(
        lambda: {"sent": [], "received": []}
    )
    for index in range(2, len(snapshots)):
        pair = analyse_traffic_intelligence([snapshots[index], snapshots[index - 1]])
        if not pair.get("available"):
            continue
        for item in pair.get("interfaces", []):
            for key, metric in (("sent", "sent_mbps"), ("received", "received_mbps")):
                value = item.get(metric)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    samples_by_interface[item["name"]][key].append(float(value))

    latest = analyse_traffic_intelligence(snapshots[:2])
    if not latest.get("available"):
        return {
            "available": False,
            "message": latest.get("message", "Latest traffic interval is unavailable."),
            "interfaces": [],
        }

    results = []
    for item in latest.get("interfaces", []):
        baseline = samples_by_interface.get(item["name"], {"sent": [], "received": []})
        metrics = {}
        deviations = []
        for key, field in (("sent", "sent_mbps"), ("received", "received_mbps")):
            history = baseline[key]
            current = item.get(field)
            enough = len(history) >= minimum_samples
            centre = median(history) if history else None
            mad = median([abs(value - centre) for value in history]) if history else None
            threshold = max(0.1, centre * 0.5, 3 * 1.4826 * mad) if centre is not None and mad is not None else None
            unusual = bool(
                enough and isinstance(current, (int, float))
                and centre is not None and threshold is not None
                and current > centre + threshold
            )
            metrics[key] = {
                "current_mbps": current,
                "baseline_median_mbps": round(centre, 3) if centre is not None else None,
                "baseline_mad_mbps": round(mad, 3) if mad is not None else None,
                "baseline_samples": len(history),
                "sufficient_history": enough,
                "deviation_detected": unusual,
            }
            if unusual:
                deviations.append(f"unusual_{key}_traffic_growth")

        results.append({
            "interface": item["name"],
            "sent": metrics["sent"],
            "received": metrics["received"],
            "deviations": deviations,
            "review_required": bool(deviations),
            "interpretation": (
                "A deviation from this interface's earlier measured rates; investigate context "
                "before attributing it to congestion, an application, or malicious activity."
            ),
        })

    return {
        "available": True,
        "minimum_baseline_samples": minimum_samples,
        "interfaces": results,
        "findings": [
            {
                "interface": item["interface"],
                "signal": signal,
                "evidence": {"sent": item["sent"], "received": item["received"]},
                "attack_confirmed": False,
            }
            for item in results
            for signal in item["deviations"]
        ],
        "method": (
            "Per-interface median and median absolute deviation of earlier adjacent-snapshot "
            "rates; the latest interval is excluded from its baseline."
        ),
        "limitations": [
            "At least the configured number of earlier valid rate samples is required per direction.",
            "A deviation is a statistical review signal, not proof of an attack or application identity.",
            "Irregular snapshot intervals and changing network workloads affect comparisons.",
            "Missing counters, interface renames, and counter resets can reduce available samples.",
            "No packet payloads are inspected and no network settings are changed.",
        ],
    }
