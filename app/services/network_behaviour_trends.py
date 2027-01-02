"""Compare recent network behaviour with an earlier observation window."""

import statistics
from pathlib import Path
from typing import Any

from app.services.health_history import get_health_check_history


def analyse_network_behaviour_trends(
    db_path: str | Path | None = None,
    history_limit: int = 100,
    window_size: int = 5,
    minimum_samples: int = 3,
) -> dict[str, Any]:
    """Classify per-target recent changes using two non-overlapping history windows."""
    if not 10 <= history_limit <= 500:
        raise ValueError("history_limit must be between 10 and 500.")
    if not 3 <= window_size <= 50:
        raise ValueError("window_size must be between 3 and 50.")
    if not 2 <= minimum_samples <= window_size:
        raise ValueError("minimum_samples must be between 2 and window_size.")

    history = get_health_check_history(limit=history_limit, db_path=db_path)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for run in history.get("runs", []):
        for check in run.get("checks", []):
            grouped.setdefault(str(check.get("name", "unknown")), []).append(check)

    trends: list[dict[str, Any]] = []
    insufficient: list[str] = []
    for name, samples in sorted(grouped.items()):
        recent = samples[:window_size]
        previous = samples[window_size:window_size * 2]
        if len(recent) < minimum_samples or len(previous) < minimum_samples:
            insufficient.append(name)
            trends.append({
                "target": name,
                "classification": "insufficient_history",
                "recent_samples": len(recent),
                "previous_samples": len(previous),
                "evidence": [],
            })
            continue

        def metrics(window: list[dict[str, Any]]) -> dict[str, Any]:
            reachable = [item.get("reachable") is True for item in window]
            latencies = [
                float(item["latency_ms"])
                for item in window
                if item.get("reachable") is True
                and isinstance(item.get("latency_ms"), (int, float))
                and not isinstance(item.get("latency_ms"), bool)
                and item["latency_ms"] >= 0
            ]
            return {
                "availability_percent": round(
                    sum(reachable) / len(reachable) * 100, 1
                ),
                "median_latency_ms": (
                    round(statistics.median(latencies), 2) if latencies else None
                ),
                "samples": len(window),
            }

        recent_metrics = metrics(recent)
        previous_metrics = metrics(previous)
        availability_delta = round(
            recent_metrics["availability_percent"]
            - previous_metrics["availability_percent"],
            1,
        )
        previous_latency = previous_metrics["median_latency_ms"]
        recent_latency = recent_metrics["median_latency_ms"]
        latency_delta = (
            round(recent_latency - previous_latency, 2)
            if recent_latency is not None and previous_latency is not None
            else None
        )
        evidence = [
            f"Availability changed by {availability_delta:+.1f} percentage points.",
        ]
        if latency_delta is not None:
            evidence.append(f"Median latency changed by {latency_delta:+.2f} ms.")

        degraded = availability_delta <= -20 or (
            latency_delta is not None
            and latency_delta >= max(20.0, previous_latency * 0.5)
        )
        improved = availability_delta >= 20 or (
            latency_delta is not None
            and latency_delta <= -max(20.0, previous_latency * 0.5)
        )
        classification = (
            "degrading" if degraded else "improving" if improved else "stable"
        )
        trends.append({
            "target": name,
            "classification": classification,
            "recent": recent_metrics,
            "previous": previous_metrics,
            "availability_delta_percentage_points": availability_delta,
            "median_latency_delta_ms": latency_delta,
            "evidence": evidence,
            "interpretation": (
                "Window comparison is a trend signal, not a confirmed cause."
            ),
        })

    return {
        "available": bool(trends),
        "target_count": len(trends),
        "trend_count": sum(
            item["classification"] != "insufficient_history" for item in trends
        ),
        "degrading_count": sum(
            item["classification"] == "degrading" for item in trends
        ),
        "improving_count": sum(
            item["classification"] == "improving" for item in trends
        ),
        "stable_count": sum(
            item["classification"] == "stable" for item in trends
        ),
        "insufficient_history": insufficient,
        "window_size": window_size,
        "minimum_samples": minimum_samples,
        "trends": trends,
        "method": (
            "Compares the newest non-overlapping window with the immediately preceding "
            "window using availability and median successful-check latency."
        ),
        "limitations": [
            "Only recorded health-check observations are included; missing checks are unknown.",
            "A trend can reflect workload, endpoint, routing, or measurement changes.",
            (
                "TCP connection latency is not equivalent to packet latency "
                "or application performance."
            ),
            "Classification thresholds are deterministic review heuristics, not predictions.",
            (
                "No active probes are added by this analysis endpoint and "
                "no network settings are changed."
            ),
        ],
    }
