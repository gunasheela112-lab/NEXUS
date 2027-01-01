"""Historical network degradation analysis using saved health observations."""

from pathlib import Path
from typing import Any

from app.services.baselines import analyse_network_baselines
from app.services.health_history import get_health_check_history


def analyse_network_degradation(
    db_path: str | Path | None = None,
    history_limit: int = 100,
    persistence_samples: int = 3,
) -> dict[str, Any]:
    """Identify persistent latency elevation and repeated connectivity failures."""
    if not 10 <= history_limit <= 500:
        raise ValueError("history_limit must be between 10 and 500.")
    if not 2 <= persistence_samples <= 10:
        raise ValueError("persistence_samples must be between 2 and 10.")

    history = get_health_check_history(limit=history_limit, db_path=db_path)
    baselines = analyse_network_baselines(
        db_path=db_path,
        minimum_samples=3,
        history_limit=history_limit,
    )
    baseline_by_name = {
        item["name"]: item for item in baselines.get("targets", [])
    }
    grouped: dict[str, list[dict[str, Any]]] = {}
    for run in history.get("runs", []):
        for check in run.get("checks", []):
            grouped.setdefault(str(check.get("name", "unknown")), []).append(check)

    targets = []
    for name, samples in sorted(grouped.items()):
        baseline = baseline_by_name.get(name, {})
        consecutive_failures = 0
        for sample in samples:
            if sample.get("reachable") is True:
                break
            if sample.get("reachable") is False:
                consecutive_failures += 1
            else:
                break

        baseline_latency = baseline.get("baseline_latency_ms")
        recent = samples[:persistence_samples]
        recent_latencies = [
            float(item["latency_ms"])
            for item in recent
            if item.get("reachable") is True
            and isinstance(item.get("latency_ms"), (int, float))
            and item["latency_ms"] >= 0
        ]
        latency_threshold = baseline.get("latency_deviation_threshold_ms")
        persistent_latency = (
            len(recent_latencies) == persistence_samples
            and baseline_latency is not None
            and isinstance(latency_threshold, (int, float))
            and all(value > latency_threshold for value in recent_latencies)
        )
        recent_availability = (
            round(
                sum(item.get("reachable") is True for item in recent)
                / len(recent) * 100,
                1,
            )
            if recent
            else None
        )
        signals = []
        if consecutive_failures >= 2:
            signals.append("repeated_connectivity_failure")
        if persistent_latency:
            signals.append("persistent_latency_degradation")
        if baseline.get("deviation_detected"):
            signals.append("latest_baseline_deviation")

        possible_checks = []
        if "repeated_connectivity_failure" in signals:
            possible_checks.extend([
                "Check local interface and link status.",
                "Compare gateway reachability with external endpoint reachability.",
                "Review recent DNS and routing changes.",
            ])
        if "persistent_latency_degradation" in signals:
            possible_checks.extend([
                "Repeat measurements over a longer interval.",
                "Compare gateway, DNS, and external endpoint latency separately.",
                "Review interface utilisation and error/drop counter trends.",
            ])
        if not possible_checks and signals:
            possible_checks.append(
                "Repeat the measurement and compare independent network observation sources."
            )

        targets.append({
            "name": name,
            "samples_available": len(samples),
            "consecutive_failures": consecutive_failures,
            "recent_availability_percent": recent_availability,
            "baseline_latency_ms": baseline_latency,
            "recent_average_latency_ms": (
                round(sum(recent_latencies) / len(recent_latencies), 2)
                if recent_latencies else None
            ),
            "persistent_latency_degradation": persistent_latency,
            "baseline_deviation_detected": bool(baseline.get("deviation_detected")),
            "signals": signals,
            "possible_diagnostic_checks": possible_checks,
            "severity": (
                "critical" if "repeated_connectivity_failure" in signals
                else "warning" if signals
                else "normal"
            ),
        })

    return {
        "available": bool(history.get("available")),
        "target_count": len(targets),
        "degraded_target_count": sum(bool(item["signals"]) for item in targets),
        "targets": targets,
        "persistence_samples": persistence_samples,
        "history_limit": history_limit,
        "method": (
            "Combines saved health history and robust baseline deviations. "
            "Latency persistence requires every recent sample to exceed the baseline threshold."
        ),
        "limitations": [
            "Requires recorded health checks; missing samples can hide intermittent problems.",
            "TCP connection checks are not equivalent to end-to-end packet loss or ICMP latency.",
            "Possible diagnostic checks are investigation suggestions, not confirmed root causes.",
            "Concurrent application load, routing changes, filtering, and endpoint "
            "conditions can affect measurements.",
            "No active remediation or network configuration changes are performed.",
        ],
    }
