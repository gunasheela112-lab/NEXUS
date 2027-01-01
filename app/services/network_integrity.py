"""Passive gateway, DHCP, and ARP integrity analysis from supplied observations."""

from collections import defaultdict
from ipaddress import ip_address
from typing import Any


def analyse_network_integrity(
    observations: list[dict[str, Any]],
    expected_gateway: str | None = None,
    trusted_dhcp_servers: list[str] | None = None,
) -> dict[str, object]:
    """Flag conflicting ARP bindings, unexpected gateways, and untrusted DHCP servers.

    This function analyses operator-supplied metadata only. It does not capture packets,
    query devices, or make configuration changes.
    """
    if not isinstance(observations, list) or not observations or len(observations) > 500:
        raise ValueError("Provide between 1 and 500 network observations.")

    def normalise_ip(value: Any, field: str) -> str:
        try:
            return str(ip_address(str(value)))
        except ValueError as exc:
            raise ValueError(f"{field} must be a valid IP address.") from exc

    def normalise_mac(value: Any, field: str) -> str:
        if not isinstance(value, str):
            raise ValueError(f"{field} must be a valid MAC address.")
        parts = value.lower().replace("-", ":").split(":")
        if len(parts) != 6:
            raise ValueError(f"{field} must be a valid MAC address.")
        try:
            octets = [int(part, 16) for part in parts]
        except ValueError as exc:
            raise ValueError(f"{field} must be a valid MAC address.") from exc
        if any(len(part) != 2 for part in parts) or any(not 0 <= item <= 255 for item in octets):
            raise ValueError(f"{field} must be a valid MAC address.")
        return ":".join(f"{item:02x}" for item in octets)

    gateway = normalise_ip(expected_gateway, "expected_gateway") if expected_gateway else None
    trusted = {
        normalise_ip(value, "trusted_dhcp_servers")
        for value in (trusted_dhcp_servers or [])
    }
    if len(trusted) > 50:
        raise ValueError("A maximum of 50 trusted DHCP servers is allowed.")

    arp_bindings: dict[str, set[str]] = defaultdict(set)
    dhcp_servers: set[str] = set()
    observed_gateways: set[str] = set()
    for item in observations:
        if not isinstance(item, dict):
            raise ValueError("Each observation must be an object.")
        kind = item.get("observation_type")
        if kind == "arp_binding":
            address = normalise_ip(item.get("ip_address"), "ip_address")
            mac = normalise_mac(item.get("mac_address"), "mac_address")
            arp_bindings[address].add(mac)
        elif kind == "dhcp_offer":
            dhcp_servers.add(normalise_ip(item.get("server_ip"), "server_ip"))
        elif kind == "gateway":
            observed_gateways.add(normalise_ip(item.get("gateway_ip"), "gateway_ip"))
        else:
            raise ValueError("Unsupported observation_type.")

    findings: list[dict[str, object]] = []
    for address, macs in sorted(arp_bindings.items()):
        if len(macs) > 1:
            findings.append({
                "signal": "conflicting_arp_binding",
                "entity": address,
                "priority": "review",
                "evidence": [
                    f"IP address {address} was associated with {len(macs)} distinct MAC addresses."
                ],
                "mac_addresses": sorted(macs),
                "interpretation": (
                    "Possible address conflict or ARP inconsistency; failover, virtual IPs, "
                    "proxy ARP, or stale observations may also explain the difference."
                ),
            })

    for server in sorted(dhcp_servers):
        if trusted and server not in trusted:
            findings.append({
                "signal": "unrecognised_dhcp_server",
                "entity": server,
                "priority": "review",
                "evidence": [
                    f"DHCP offer metadata identifies server {server}, which is not "
                    "in the supplied trusted list."
                ],
                "interpretation": (
                    "The server is not recognised by the operator-supplied allowlist; "
                    "this does not establish that it is rogue."
                ),
            })

    if gateway and observed_gateways and observed_gateways != {gateway}:
        findings.append({
            "signal": "unexpected_gateway_observation",
            "entity": gateway,
            "priority": "review",
            "evidence": [
                "The supplied gateway observations did not contain only the expected gateway.",
                f"{len(observed_gateways)} distinct gateway address(es) were observed.",
            ],
            "observed_gateways": sorted(observed_gateways),
            "interpretation": (
                "Routing changes, multiple interfaces, VPNs, or incomplete observations "
                "may explain the difference."
            ),
        })

    return {
        "available": True,
        "observations_analysed": len(observations),
        "finding_count": len(findings),
        "findings": findings,
        "attack_confirmed": False,
        "method": (
            "Deterministic analysis of operator-supplied ARP binding, DHCP offer, and "
            "gateway metadata. No packet capture, active probing, or configuration changes."
        ),
        "limitations": [
            "Observations are not authenticated and may be incomplete, stale, or duplicated.",
            (
                "Multiple ARP bindings can result from legitimate failover, "
                "proxy ARP, or address reuse."
            ),
            (
                "A DHCP server absent from the trusted list is unrecognised, "
                "not automatically malicious."
            ),
            "Gateway observations may differ across interfaces, VPNs, or routing tables.",
            "No finding proves spoofing, a rogue server, compromise, or malicious intent.",
        ],
    }
