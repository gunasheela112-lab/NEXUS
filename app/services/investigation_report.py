"""Consolidated, evidence-based investigation reports for the latest LAN scan."""

from pathlib import Path

from app.services.discovery_history import get_discovery_events
from app.services.security_assessment import assess_network_events
from app.services.service_profiles import get_latest_device_roles, get_latest_service_profiles
from app.services.topology import get_latest_network_topology


def build_investigation_report(db_path: str | Path | None = None) -> dict[str, object]:
    """Combine latest-scan observations without presenting heuristics as facts."""
    topology = get_latest_network_topology(db_path)
    profiles = get_latest_service_profiles(db_path)
    roles = get_latest_device_roles(db_path)

    if not topology.get("available", False):
        return {
            "available": False,
            "message": topology.get(
                "message", "Complete an authorised LAN discovery scan first."
            ),
            "report": None,
        }

    discovery_events = get_discovery_events(db_path)
    assessment = assess_network_events(
        discovery_events.get("events", []) if discovery_events.get("available") else []
    )
    profile_items = profiles.get("profiles", [])
    role_items = roles.get("roles", [])
    observed_services = sum(
        len(profile.get("possible_services", [])) for profile in profile_items
    )
    unclassified_ports = sum(
        len(profile.get("unclassified_ports", [])) for profile in profile_items
    )

    report = {
        "scan": {
            "scan_id": topology["scan_id"],
            "timestamp": topology["timestamp"],
            "subnet": topology["subnet"],
            "hosts_checked": topology["hosts_checked"],
            "responding_hosts": topology["count"],
        },
        "summary": {
            "responding_hosts": topology["count"],
            "possible_services": observed_services,
            "unclassified_ports": unclassified_ports,
            "tentative_device_roles": len(role_items),
            "security_review_findings": assessment["count"],
            "comparison_available": discovery_events.get("available", False),
        },
        "hosts": [
            {
                "ip_address": profile["ip_address"],
                "observed_tcp_ports": profile["observed_ports"],
                "possible_services": profile["possible_services"],
                "unclassified_ports": profile["unclassified_ports"],
                "possible_role": next(
                    (
                        role["possible_role"]
                        for role in role_items
                        if role["ip_address"] == profile["ip_address"]
                    ),
                    "unknown_host",
                ),
                "role_confidence": "low",
            }
            for profile in profile_items
        ],
        "security_assessment": assessment,
        "topology": {
            "node_count": len(topology["nodes"]),
            "relationship_count": len(topology["edges"]),
            "limitations": topology["limitations"],
        },
        "evidence_and_limitations": [
            "The report uses the latest completed authorised private-subnet TCP discovery scan.",
            (
                "A responding TCP port does not verify the service, device identity, "
                "or operating system."
            ),
            "Role classifications are heuristic hints with low confidence.",
            "Security findings are review suggestions, not confirmed attacks or vulnerabilities.",
            "A comparison is included only when the two latest scans cover the same subnet.",
            "No packet payloads, credentials, banners, or service versions are collected.",
        ],
    }
    return {"available": True, "report": report}
