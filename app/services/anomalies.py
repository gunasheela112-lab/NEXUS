"""Deterministic behavioural anomaly signals from recorded network history."""

from pathlib import Path
from typing import Any

from app.services.baselines import analyse_network_baselines
from app.services.discovery_history import get_discovery_events


def build_behavioural_anomalies(
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Combine discovery changes and health-baseline deviations as review leads.

    Signals describe changes in observations. They do not identify an attacker,
    prove a service is running, or establish that a change is unauthorised.
    """
    discovery = get_discovery_events(db_path=db_path)
    baselines = analyse_network_baselines(db_path=db_path)
    anomalies: list[dict[str, Any]] = []

    for event in discovery.get("events", []):
        event_type = event.get("type")
        ip_address = str(event.get("ip_address", "unknown"))
        if event_type == "host_newly_observed":
            anomalies.append({
                "entity": ip_address,
                "category": "new_host_observation",
                "severity": "informational",
                "source": "authorised_discovery_history",
                "evidence": [str(event.get("message", "Host newly responded."))],
                "recommended_review": (
                    "Confirm whether this host is expected on the authorised subnet."
                ),
            })
        elif event_type == "host_ports_changed" and event.get("added_ports"):
            ports = sorted({int(port) for port in event["added_ports"]})
            anomalies.append({
                "entity": ip_address,
                "category": "new_tcp_port_response",
                "severity": "review",
                "source": "authorised_discovery_history",
                "evidence": [f"TCP port {port} newly accepted a connection." for port in ports],
                "recommended_review": (
                    "Verify the service owner, intended exposure, and access restrictions."
                ),
            })

    for target in baselines.get("targets", []):
        if not target.get("deviation_detected"):
            continue
        reasons = [str(reason) for reason in target.get("reasons", [])]
        anomalies.append({
            "entity": str(target.get("name", "unknown target")),
            "category": "health_baseline_deviation",
            "severity": "warning",
            "source": "historical_health_baseline",
            "evidence": reasons or [
                "Latest health observation differs from its historical baseline."
            ],
            "recommended_review": (
                "Repeat the check and inspect gateway, DNS, and upstream connectivity "
                "before attributing a cause."
            ),
        })

    anomalies.sort(key=lambda item: (
        {"warning": 0, "review": 1, "informational": 2}.get(item["severity"], 3),
        item["entity"],
        item["category"],
    ))
    return {
        "available": bool(discovery.get("available") or baselines.get("available")),
        "anomalies": anomalies,
        "count": len(anomalies),
        "sources_available": {
            "discovery_comparison": bool(discovery.get("available")),
            "health_baseline": bool(baselines.get("available")),
        },
        "limitations": [
            "An anomaly is an unusual recorded observation, not proof of malicious activity "
            "or an attack.",
            "Discovery comparisons require two latest scans of the same subnet; a TCP "
            "response does not verify a service.",
            "Health deviations require sufficient historical samples and can reflect ordinary "
            "network or workload changes.",
            "No packet payloads are inspected and no network configuration is changed.",
        ],
    }
