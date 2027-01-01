"""Evidence-limited topology view for the latest authorised LAN scan."""

import json
import os
import sqlite3
from pathlib import Path


def get_latest_network_topology(
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Represent the scanned subnet, responding hosts, and observed TCP services.

    Edges describe scan membership and TCP responses only. They are not physical
    links, routing paths, or proof of direct device-to-device connectivity.
    """
    path = Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))
    if not path.exists():
        return {
            "available": False,
            "message": "No authorised discovery scan is recorded yet.",
            "nodes": [],
            "edges": [],
            "count": 0,
        }

    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        scan = connection.execute(
            "SELECT id, timestamp, subnet, hosts_checked "
            "FROM discovery_scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if scan is None:
            return {
                "available": False,
                "message": "No authorised discovery scan is recorded yet.",
                "nodes": [],
                "edges": [],
                "count": 0,
            }
        observations = connection.execute(
            "SELECT ip_address, open_ports_json FROM discovery_observations "
            "WHERE scan_id = ? ORDER BY ip_address",
            (scan["id"],),
        ).fetchall()

    subnet_id = "subnet:" + scan["subnet"]
    nodes: list[dict[str, object]] = [
        {
            "id": subnet_id,
            "type": "subnet",
            "label": scan["subnet"],
            "details": "Authorised scan scope",
        }
    ]
    edges: list[dict[str, str]] = []
    for row in observations:
        ip_address = row["ip_address"]
        host_id = "host:" + ip_address
        ports = sorted(set(json.loads(row["open_ports_json"])))
        nodes.append(
            {
                "id": host_id,
                "type": "host",
                "label": ip_address,
                "details": f"{len(ports)} responding TCP port(s)",
                "open_ports": ports,
            }
        )
        edges.append(
            {
                "source": subnet_id,
                "target": host_id,
                "relationship": "responded_in_scan",
            }
        )
        for port in ports:
            service_id = f"service:{ip_address}:{port}"
            nodes.append(
                {
                    "id": service_id,
                    "type": "observed_tcp_port",
                    "label": f"TCP {port}",
                    "details": "Connection accepted during discovery",
                }
            )
            edges.append(
                {
                    "source": host_id,
                    "target": service_id,
                    "relationship": "tcp_port_responded",
                }
            )

    return {
        "available": True,
        "scan_id": scan["id"],
        "timestamp": scan["timestamp"],
        "subnet": scan["subnet"],
        "hosts_checked": scan["hosts_checked"],
        "nodes": nodes,
        "edges": edges,
        "count": len(observations),
        "limitations": [
            "This is a logical view of one authorised scan, not a physical network map.",
            "Subnet membership does not prove a direct link between the scanner and each host.",
            "A responding TCP port is not verified service identification.",
            (
                "Switches, routers, VLAN paths, wireless access points, "
                "and hidden hosts are not inferred."
            ),
        ],
    }
