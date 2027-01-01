"""Bounded TCP-based network performance measurements."""

# ruff: noqa: E501

from statistics import median
from time import sleep

from app.services.connectivity import TARGETS, check_tcp_target


def measure_network_performance(
    samples: int = 3,
    interval_seconds: float = 0.1,
) -> dict[str, object]:
    """Measure latency and failed connection ratio for a small fixed target set."""
    if not 1 <= samples <= 5:
        raise ValueError("Samples must be between 1 and 5.")
    if not 0 <= interval_seconds <= 1:
        raise ValueError("Interval must be between 0 and 1 second.")

    targets = []
    for target in TARGETS:
        observations = []
        for index in range(samples):
            result = check_tcp_target(target["host"], target["port"])
            observations.append(
                {
                    "sample": index + 1,
                    "reachable": result["reachable"],
                    "latency_ms": result["latency_ms"],
                    "error": result["error"],
                }
            )
            if index < samples - 1 and interval_seconds:
                sleep(interval_seconds)

        latencies = [
            item["latency_ms"]
            for item in observations
            if isinstance(item["latency_ms"], (int, float))
        ]
        differences = [
            abs(latencies[index] - latencies[index - 1])
            for index in range(1, len(latencies))
        ]
        successful = len(latencies)
        ordered_latencies = sorted(latencies)
        p95_index = max(0, int(0.95 * len(ordered_latencies) + 0.999999) - 1)
        jitter_ms = round(median(differences), 2) if differences else None
        targets.append(
            {
                "name": target["name"],
                "host": target["host"],
                "port": target["port"],
                "samples": samples,
                "successful_samples": successful,
                "failed_samples": samples - successful,
                "packet_loss_percent": round((samples - successful) / samples * 100, 1),
                "average_latency_ms": round(sum(latencies) / successful, 2)
                if successful
                else None,
                "median_latency_ms": round(median(latencies), 2) if latencies else None,
                "p95_latency_ms": (
                    round(ordered_latencies[p95_index], 2) if ordered_latencies else None
                ),
                "jitter_estimate_ms": jitter_ms,
                "jitter_method": "Median absolute difference between consecutive successful TCP samples",
                "minimum_latency_ms": min(latencies) if latencies else None,
                "maximum_latency_ms": max(latencies) if latencies else None,
                "average_latency_variation_ms": (
                    round(sum(differences) / len(differences), 2) if differences else None
                ),
                "observations": observations,
            }
        )

    return {
        "available": True,
        "measurement": "TCP connection establishment",
        "sample_count": samples,
        "interval_seconds": interval_seconds,
        "targets": targets,
        "limitations": [
            "This measures TCP connection establishment time, not ICMP round-trip time.",
            "A failed TCP connection may reflect filtering or service availability, not packet loss across the whole network.",
            "Results cover only the configured test endpoints and the current measurement window.",
            "Short samples are not a long-term performance baseline and may be affected by server load or routing.",
            "No application payload is sent and no network settings are changed.",
        ],
    }
