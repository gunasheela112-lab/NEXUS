"""Deduplicate identical anomaly observations without hiding distinct evidence."""

from collections import defaultdict
from typing import Any


def build_signal_quality_report(
    anomalies: list[dict[str, Any]],
) -> dict[str, object]:
    """Group exact entity/category/source signals and retain their unique evidence."""
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for anomaly in anomalies:
        key = (
            str(anomaly.get("entity", "unknown")),
            str(anomaly.get("category", "unknown")),
            str(anomaly.get("source", "unknown")),
        )
        grouped[key].append(anomaly)

    signals: list[dict[str, Any]] = []
    for (entity, category, source), observations in sorted(grouped.items()):
        evidence: list[str] = []
        for observation in observations:
            for item in observation.get("evidence", []):
                value = str(item)
                if value not in evidence:
                    evidence.append(value)
        severities = [str(item.get("severity", "informational")) for item in observations]
        severity = min(
            severities,
            key=lambda value: {
                "critical": 0,
                "warning": 1,
                "review": 2,
                "informational": 3,
            }.get(value, 4),
        )
        signals.append({
            "entity": entity,
            "category": category,
            "source": source,
            "severity": severity,
            "observation_count": len(observations),
            "pattern": "repeated_observation" if len(observations) > 1 else "single_observation",
            "evidence": evidence,
            "recommended_review": str(
                observations[0].get("recommended_review", "Review the available evidence.")
            ),
        })

    return {
        "available": bool(anomalies),
        "input_observation_count": len(anomalies),
        "unique_signal_count": len(signals),
        "duplicate_observation_count": len(anomalies) - len(signals),
        "repeated_signal_count": sum(
            item["pattern"] == "repeated_observation" for item in signals
        ),
        "signals": signals,
        "method": (
            "Groups exact entity, category, and source matches. Unique evidence is retained; "
            "severity is not increased by repetition."
        ),
        "limitations": [
            "Repeated records may originate from repeated scans of the same underlying condition.",
            "Matching labels do not prove independent corroboration or a common cause.",
            "Signals are not silently discarded; grouping is for analyst review only.",
            "This report does not determine whether an observation is a false positive.",
        ],
    }
