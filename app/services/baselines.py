"""Historical network baselines and conservative deviation detection."""

from __future__ import annotations

import statistics
from pathlib import Path
from typing import Any

from app.services.health_history import get_health_check_history

DEFAULT_MINIMUM_SAMPLES = 5
DEFAULT_HISTORY_LIMIT = 100


def analyse_network_baselines(
    db_path: str | Path | None = None,
    minimum_samples: int = DEFAULT_MINIMUM_SAMPLES,
    history_limit: int = DEFAULT_HISTORY_LIMIT,
) -> dict[str, object]:
    """Compare the newest health sample with earlier observations for each target.

    Latency uses a median and median absolute deviation so a single old spike
    has limited influence. The latest sample is never included in its own
    baseline. A target needs a minimum number of earlier observations.
    """
    history = get_health_check_history(limit=history_limit, db_path=db_path)
    targets: list[dict[str, Any]] = []
    insufficient: list[str] = []

    for summary in history.get("targets", []):
        name = str(summary["name"])
        samples = [
            check
            for run in history.get("runs", [])
            for check in run.get("checks", [])
            if check.get("name") == name
        ]
        if len(samples) < 2:
            insufficient.append(name)
            continue

        latest = samples[0]
        previous = samples[1:]
        if len(previous) < minimum_samples:
            insufficient.append(name)
            continue

        previous_reachable = [item.get("reachable") is True for item in previous]
        availability = round(
            sum(previous_reachable) / len(previous_reachable) * 100, 1
        )
        latency_values = [
            float(item["latency_ms"])
            for item in previous
            if item.get("reachable") is True
            and isinstance(item.get("latency_ms"), (int, float))
            and item["latency_ms"] >= 0
        ]
        baseline_latency = (
            round(statistics.median(latency_values), 2) if latency_values else None
        )
        latest_latency = latest.get("latency_ms")
        reasons: list[str] = []
        latency_threshold = None

        if latest.get("reachable") is False and availability >= 80:
            reasons.append(
                "Latest connectivity check failed although earlier availability was at least 80%."
            )

        if (
            baseline_latency is not None
            and latest.get("reachable") is True
            and isinstance(latest_latency, (int, float))
            and latest_latency >= 0
        ):
            deviations = [
                abs(value - baseline_latency) for value in latency_values
            ]
            mad = statistics.median(deviations) if deviations else 0.0
            allowed_deviation = max(
                20.0,
                baseline_latency * 0.5,
                3.0 * 1.4826 * mad,
            )
            latency_threshold = round(baseline_latency + allowed_deviation, 2)
            if latest_latency > latency_threshold:
                reasons.append(
                    "Latest latency is above the robust historical deviation threshold."
                )

        targets.append(
            {
                "name": name,
                "historical_samples": len(previous),
                "baseline_availability_percent": availability,
                "baseline_latency_ms": baseline_latency,
                "latest_reachable": latest.get("reachable"),
                "latest_latency_ms": latest_latency,
                "latency_deviation_threshold_ms": latency_threshold,
                "deviation_detected": bool(reasons),
                "reasons": reasons,
                "interpretation": (
                    "Historical deviation requiring review; not proof of a fault or attack."
                    if reasons
                    else "Latest observation is within the calculated baseline."
                ),
            }
        )

    return {
        "available": bool(targets),
        "targets": targets,
        "target_count": len(targets),
        "deviation_count": sum(item["deviation_detected"] for item in targets),
        "insufficient_history": insufficient,
        "minimum_historical_samples": minimum_samples,
        "history_limit": history_limit,
        "method": (
            "Latest observation compared with earlier samples; latency baseline "
            "uses median and median absolute deviation."
        ),
        "limitations": [
            "At least the configured minimum number of earlier samples is required.",
            "A baseline can be distorted by changing workloads or network conditions.",
            "A deviation is an investigation lead, not proof of a cause or attack.",
            "Baselines are recalculated from stored history and do not train a predictive model.",
        ],
    }
