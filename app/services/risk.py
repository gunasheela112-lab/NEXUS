"""Transparent local-evidence risk prioritisation for NEXUS."""

from pathlib import Path
from typing import Any

from app.services.anomalies import build_behavioural_anomalies
from app.services.correlation import build_correlation_analysis
from app.services.discovery_history import get_discovery_events
from app.services.security_assessment import assess_network_events

SENSITIVE_PORTS = {21, 23, 445, 3389, 5900}
PORT_WEIGHTS = {21: 20, 23: 25, 445: 20, 3389: 25, 5900: 20, 22: 10, 8080: 5}


def _priority(score: int) -> str:
    if score >= 60:
        return "high"
    if score >= 30:
        return "moderate"
    return "low"


def build_risk_priorities(
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Score observed entities using explainable, bounded local evidence only."""
    anomaly_data = build_behavioural_anomalies(db_path=db_path)
    discovery = get_discovery_events(db_path=db_path)
    correlation = build_correlation_analysis(db_path=db_path)
    assessment = assess_network_events(
        discovery.get("events", []) if discovery.get("available") else []
    )

    grouped: dict[str, dict[str, Any]] = {}

    def add_signal(
        entity: str,
        source: str,
        points: int,
        reason: str,
        evidence: list[str],
    ) -> None:
        item = grouped.setdefault(entity, {
            "entity": entity,
            "score": 0,
            "signals": [],
            "evidence": [],
            "sources": set(),
            "reasons": [],
        })
        item["score"] = min(100, item["score"] + points)
        item["sources"].add(source)
        item["signals"].append(reason)
        item["evidence"].extend(evidence)
        item["reasons"].append(f"+{points}: {reason}")

    for anomaly in anomaly_data.get("anomalies", []):
        entity = str(anomaly.get("entity", "unknown"))
        category = anomaly.get("category")
        if category == "new_host_observation":
            add_signal(
                entity, "discovery", 10, "New host observation",
                [str(value) for value in anomaly.get("evidence", [])],
            )
        elif category == "new_tcp_port_response":
            evidence = [str(value) for value in anomaly.get("evidence", [])]
            ports = {
                int(port)
                for value in evidence
                for port in __import__("re").findall(r"TCP port (\\d+)", value)
            }
            points = max((PORT_WEIGHTS.get(port, 5) for port in ports), default=10)
            add_signal(
                entity, "discovery", points, "New TCP port response",
                evidence or ["A TCP port newly accepted a connection."],
            )
        elif category == "health_baseline_deviation":
            add_signal(
                entity, "health_baseline", 15, "Health baseline deviation",
                [str(value) for value in anomaly.get("evidence", [])],
            )

    for finding in assessment.get("findings", []):
        entity = str(finding.get("ip_address", "unknown"))
        signal = str(finding.get("signal", "security_review"))
        if signal == "new_remote_or_file_service_response":
            add_signal(
                entity, "security_assessment", 5, "Security review finding",
                [str(value) for value in finding.get("evidence", [])],
            )

    correlated_entities = {
        str(item.get("entity"))
        for item in correlation.get("correlations", [])
        if item.get("entity")
    }
    for entity in correlated_entities:
        if entity in grouped:
            grouped[entity]["score"] = min(100, grouped[entity]["score"] + 15)
            grouped[entity]["reasons"].append(
                "+15: Independent observation sources correlate on this entity"
            )
            grouped[entity]["sources"].update(
                str(source)
                for source in next(
                    (item.get("sources", []) for item in correlation.get("correlations", [])
                     if str(item.get("entity")) == entity),
                    [],
                )
            )

    priorities = []
    for entity, item in grouped.items():
        score = item["score"]
        priorities.append({
            "entity": entity,
            "score": score,
            "priority": _priority(score),
            "signals": sorted(set(item["signals"])),
            "evidence": sorted(set(item["evidence"])),
            "sources": sorted(item["sources"]),
            "score_explanation": item["reasons"],
            "recommended_action": (
                "Review promptly with the asset owner, verify the observed service and "
                "business need, and check access controls."
                if score >= 60 else
                "Verify the host or service with its owner and compare against approved "
                "network records."
                if score >= 30 else
                "Record the observation and confirm whether the change is expected."
            ),
            "attack_confirmed": False,
            "vulnerability_confirmed": False,
        })
    priorities.sort(key=lambda item: (-int(item["score"]), str(item["entity"])))

    return {
        "available": bool(anomaly_data.get("available") or discovery.get("available")),
        "priorities": priorities,
        "count": len(priorities),
        "summary": {
            "high": sum(item["priority"] == "high" for item in priorities),
            "moderate": sum(item["priority"] == "moderate" for item in priorities),
            "low": sum(item["priority"] == "low" for item in priorities),
        },
        "method": (
            "Deterministic weighted score from recorded discovery and health anomalies; "
            "correlated independent sources add 15 points. Scores are capped at 100."
        ),
        "limitations": [
            "This is local evidence prioritisation, not an external threat-intelligence feed.",
            "Scores are triage aids, not probabilities, CVSS scores, vulnerability findings, "
            "or proof of malicious activity.",
            "A TCP response does not verify the service, software version, or exploitability.",
            "A lack of findings does not establish that a network is safe.",
            "No packet payloads are inspected and no network configuration is changed.",
        ],
    }
