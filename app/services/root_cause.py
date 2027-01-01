"""Explainable root-cause hypotheses from recorded network degradation evidence."""

from pathlib import Path
from typing import Any

from app.services.network_degradation import analyse_network_degradation


def analyse_root_causes(
    db_path: str | Path | None = None,
    history_limit: int = 100,
    persistence_samples: int = 3,
) -> dict[str, Any]:
    """Rank cautious investigation hypotheses without asserting a confirmed cause."""
    degradation = analyse_network_degradation(
        db_path=db_path,
        history_limit=history_limit,
        persistence_samples=persistence_samples,
    )
    targets = degradation.get("targets", [])
    degraded = [item for item in targets if item.get("signals")]
    failed = [
        item for item in degraded
        if "repeated_connectivity_failure" in item.get("signals", [])
    ]
    slow = [
        item for item in degraded
        if "persistent_latency_degradation" in item.get("signals", [])
        or "latest_baseline_deviation" in item.get("signals", [])
    ]

    hypotheses: list[dict[str, Any]] = []

    def add(code: str, title: str, confidence: str, evidence: list[str],
            checks: list[str], explanation: str) -> None:
        hypotheses.append({
            "hypothesis_id": code,
            "title": title,
            "confidence": confidence,
            "supporting_evidence": evidence,
            "recommended_checks": checks,
            "explanation": explanation,
            "status": "unconfirmed_hypothesis",
        })

    if failed:
        names = [str(item["name"]) for item in failed]
        evidence = [
            f"{item['name']}: {item['consecutive_failures']} consecutive failed checks."
            for item in failed
        ]
        if len(failed) == len(targets) and len(targets) > 1:
            add(
                "shared_connectivity_path",
                "Possible shared connectivity or upstream path issue",
                "moderate",
                evidence,
                [
                    "Check the local interface and default gateway.",
                    "Compare gateway reachability with each monitored endpoint.",
                    "Review approved routing, firewall, and maintenance changes.",
                ],
                "All monitored targets with recorded degradation show repeated failures; "
                "a shared path is one possible explanation.",
            )
        else:
            add(
                "target_or_path_specific_connectivity",
                "Possible target-specific or path-specific connectivity issue",
                "low",
                evidence,
                [
                    "Check the affected target independently.",
                    "Compare the target with the gateway and another known-good endpoint.",
                    "Confirm whether the endpoint is undergoing maintenance.",
                ],
                "Only a subset of monitored targets shows repeated failures, so a "
                "target-specific condition or a path segment may be involved.",
            )

    if slow:
        evidence = [
            f"{item['name']}: latency signal(s): {', '.join(item['signals'])}; "
            f"baseline={item.get('baseline_latency_ms')} ms, "
            f"recent average={item.get('recent_average_latency_ms')} ms."
            for item in slow
        ]
        if len(slow) == len(targets) and len(targets) > 1:
            add(
                "shared_latency_increase",
                "Possible shared network-path or local-load latency increase",
                "moderate",
                evidence,
                [
                    "Measure gateway and external endpoints separately.",
                    "Compare interface utilisation and error/drop counter trends.",
                    "Repeat measurements at a consistent interval.",
                ],
                "Multiple monitored targets show latency deviations; a shared path "
                "or local resource condition is worth checking.",
            )
        else:
            add(
                "endpoint_or_route_latency",
                "Possible endpoint-specific or route-specific latency",
                "low",
                evidence,
                [
                    "Compare the affected endpoint with a second endpoint.",
                    "Measure gateway latency separately.",
                    "Check endpoint-side service health and maintenance status.",
                ],
                "Latency evidence is limited to a subset of targets and does not "
                "identify where along the path the delay occurs.",
            )

    if not hypotheses and degradation.get("available"):
        add(
            "no_supported_degradation_hypothesis",
            "No root-cause hypothesis supported by current degradation signals",
            "low",
            [
                "The available recorded health checks did not meet the configured "
                "persistent degradation rules."
            ],
            [
                "Continue collecting health measurements.",
                "Review gateway, DNS, and endpoint checks if an issue is reported.",
            ],
            "Absence of a detected signal does not prove that the network is healthy.",
        )

    hypotheses.sort(
        key=lambda item: (
            {"moderate": 0, "low": 1}.get(item["confidence"], 2),
            item["hypothesis_id"],
        )
    )
    return {
        "available": bool(degradation.get("available")),
        "hypothesis_count": len(hypotheses),
        "degraded_target_count": len(degraded),
        "targets_analysed": len(targets),
        "hypotheses": hypotheses,
        "evidence_sources": ["saved_health_history", "historical_baselines"],
        "method": (
            "Rule-based comparison of which monitored targets show repeated failures "
            "or latency deviations. Confidence describes evidence coverage, not "
            "statistical probability."
        ),
        "attack_confirmed": False,
        "root_cause_confirmed": False,
        "limitations": [
            "Only recorded health-check targets and their labels are considered.",
            "No gateway, DNS, routing, packet-loss, or device evidence is inferred unless "
            "a separate measurement source supplies it.",
            "Shared endpoint failures can have causes outside the local network.",
            "Multiple targets with similar symptoms do not prove a shared cause.",
            "More samples and independent measurements are needed to isolate a fault.",
            "This analysis is read-only and does not execute diagnostic actions.",
        ],
    }
