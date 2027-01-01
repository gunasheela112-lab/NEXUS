"""Transparent, evidence-based assessment of observed network changes."""

from typing import Any

REVIEW_PORTS = {
    21: "FTP service",
    22: "SSH remote administration",
    23: "Telnet remote access",
    445: "SMB file sharing",
    3389: "Remote Desktop",
    5900: "VNC remote access",
    8080: "Alternate HTTP service",
}


def assess_network_events(events: list[dict[str, Any]]) -> dict[str, object]:
    """Prioritise observations for human review; never assert an attack."""
    findings: list[dict[str, object]] = []

    for event in events:
        event_type = event.get("type")
        ip_address = event.get("ip_address", "unknown")

        if event_type == "host_newly_observed":
            findings.append(
                {
                    "ip_address": ip_address,
                    "risk_level": "informational",
                    "confidence": "high",
                    "signal": "newly_observed_host",
                    "evidence": [
                        event.get("message", "Host responded in the latest scan.")
                    ],
                    "reason": (
                        "A newly responsive IP is an inventory change, not proof "
                        "of malicious activity."
                    ),
                    "recommended_action": (
                        "Confirm whether this host is expected on the authorised subnet."
                    ),
                }
            )

        elif event_type == "host_ports_changed":
            added_ports = sorted(set(event.get("added_ports", [])))
            review_ports = [port for port in added_ports if port in REVIEW_PORTS]

            if review_ports:
                findings.append(
                    {
                        "ip_address": ip_address,
                        "risk_level": "review",
                        "confidence": "moderate",
                        "signal": "new_remote_or_file_service_response",
                        "evidence": [
                            f"TCP port {port} responded newly ({REVIEW_PORTS[port]})."
                            for port in review_ports
                        ],
                        "reason": (
                            "A newly responding service may increase exposure depending "
                            "on the host's role, access controls, and network context."
                        ),
                        "recommended_action": (
                            "Verify the service owner, business need, patch status, "
                            "and whether access is restricted to trusted networks."
                        ),
                    }
                )

        # A host or port that stops responding is not, by itself, a security finding.

    findings.sort(
        key=lambda item: (
            {"review": 0, "informational": 1}.get(item["risk_level"], 2),
            str(item["ip_address"]),
        )
    )

    return {
        "assessment_scope": (
            "Observed changes from authorised private-subnet TCP discovery."
        ),
        "attack_confirmed": False,
        "findings": findings,
        "count": len(findings),
        "limitations": [
            "This is triage guidance, not vulnerability scanning or intrusion detection.",
            (
                "A TCP response does not establish service version, exploitability, "
                "or compromise."
            ),
            "Only changes between the two latest scans of the same subnet are assessed.",
        ],
    }
