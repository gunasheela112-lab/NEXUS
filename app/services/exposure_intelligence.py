"""Evidence-based intelligence for newly observed service exposure."""

# ruff: noqa: E501

from typing import Any

from app.services.discovery_history import get_discovery_events
from app.services.security_assessment import REVIEW_PORTS

PORT_RISK = {
    21: "elevated",
    22: "moderate",
    23: "high",
    445: "elevated",
    3389: "high",
    5900: "high",
    8080: "moderate",
}


def build_service_exposure_intelligence(
    db_path: str | None = None,
) -> dict[str, object]:
    """Summarise newly responding selected TCP ports for analyst review."""
    changes = get_discovery_events(db_path=db_path)
    if not changes.get("available"):
        return {
            "available": False,
            "message": changes.get("message", "Two comparable authorised scans are required."),
            "hosts": [],
            "findings": [],
            "attack_confirmed": False,
        }

    hosts: dict[str, dict[str, Any]] = {}
    findings = []
    for event in changes.get("events", []):
        if event.get("type") != "host_ports_changed":
            continue
        ip_address = str(event.get("ip_address", "unknown"))
        added = sorted({
            port for port in event.get("added_ports", [])
            if isinstance(port, int) and not isinstance(port, bool) and port in REVIEW_PORTS
        })
        if not added:
            continue
        levels = [PORT_RISK[port] for port in added]
        priority = "high" if "high" in levels else "elevated"
        host = {
            "ip_address": ip_address,
            "newly_responding_ports": [
                {"port": port, "possible_service": REVIEW_PORTS[port], "review_level": PORT_RISK[port]}
                for port in added
            ],
            "priority": priority,
            "recommended_review": (
                "Confirm service ownership and business need; verify authentication, patching, "
                "and network access restrictions using approved asset records."
            ),
        }
        hosts[ip_address] = host
        findings.append({
            "entity": ip_address,
            "signal": "new_service_exposure",
            "priority": priority,
            "evidence": host["newly_responding_ports"],
            "attack_confirmed": False,
            "vulnerability_confirmed": False,
        })

    return {
        "available": True,
        "from_scan_id": changes.get("from_scan_id"),
        "to_scan_id": changes.get("to_scan_id"),
        "subnet": changes.get("subnet"),
        "hosts": sorted(hosts.values(), key=lambda item: item["ip_address"]),
        "findings": findings,
        "count": len(findings),
        "method": "Compares newly responding selected TCP ports between the two latest scans of the same authorised subnet.",
        "limitations": [
            "Only ports selected in the authorised discovery scans can be compared.",
            "A TCP response does not verify the service, software version, vulnerability, or compromise.",
            "A port may respond because of an expected service or a change in filtering.",
            "This is an exposure-change review aid, not a port-scan detector or external threat feed.",
            "No payloads are captured and no network settings are changed.",
        ],
        "attack_confirmed": False,
        "vulnerability_confirmed": False,
    }
