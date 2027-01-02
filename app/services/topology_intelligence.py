"""Evidence-limited current and historical logical topology intelligence."""

from typing import Any

from app.services.discovery_history import get_discovery_events, get_discovery_history
from app.services.network_context import get_network_context
from app.services.topology import get_latest_network_topology


def build_topology_intelligence() -> dict[str, Any]:
    """Combine latest logical scan topology with comparable historical changes."""
    topology = get_latest_network_topology()
    history = get_discovery_history()
    changes = get_discovery_events()
    context = get_network_context()

    if not topology.get("available"):
        return {
            "available": False,
            "message": topology.get("message", "No authorised topology scan is available."),
            "topology": topology,
            "history": history,
            "changes": changes,
            "gateway_context": {
                "default_gateway": context.get("default_gateway"),
                "dns_servers": context.get("dns_servers", []),
            },
            "summary": {
                "subnet_count": 0,
                "host_count": 0,
                "observed_port_count": 0,
                "change_count": 0,
            },
            "limitations": [
                "An authorised discovery scan is required to build a logical topology.",
                (
                    "Configured gateway details are context only and are not linked "
                    "to a scanned host without direct evidence."
                ),
            ],
        }

    nodes = topology.get("nodes", [])
    host_count = sum(node.get("type") == "host" for node in nodes)
    port_count = sum(node.get("type") == "observed_tcp_port" for node in nodes)
    event_list = changes.get("events", []) if changes.get("available") else []

    return {
        "available": True,
        "scan_id": topology.get("scan_id"),
        "timestamp": topology.get("timestamp"),
        "subnet": topology.get("subnet"),
        "topology": topology,
        "history": history,
        "changes": changes,
        "gateway_context": {
            "default_gateway": context.get("default_gateway"),
            "dns_servers": context.get("dns_servers", []),
        },
        "summary": {
            "subnet_count": 1,
            "host_count": host_count,
            "observed_port_count": port_count,
            "change_count": len(event_list),
            "comparison_available": bool(changes.get("available")),
        },
        "limitations": [
            (
                "Historical change comparison is available only for the two newest "
                "scans of the same subnet."
            ),
            "Subnet membership and TCP responses do not establish physical links or routing paths.",
            (
                "The configured gateway is shown as local configuration context, "
                "not as a verified scanned device."
            ),
            "A host that stops responding may be offline or filtering the selected TCP ports.",
            "No device ownership, switch port, VLAN path, or wireless association is inferred.",
        ],
    }
