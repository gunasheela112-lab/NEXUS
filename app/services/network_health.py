"""Bounded read-only gateway and DNS health checks."""

# ruff: noqa: E501

import ipaddress
import platform
import re
import secrets
import socket
import struct
import subprocess

from app.services.network_context import get_network_context

DNS_TIMEOUT_SECONDS = 2.0
DOMAIN_PATTERN = re.compile(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\.?$")


def check_gateway(gateway: str) -> dict[str, object]:
    """Send one bounded ICMP echo request to the configured gateway."""
    try:
        address = ipaddress.ip_address(gateway)
    except ValueError:
        return {"address": gateway, "reachable": False, "method": "icmp_echo", "error": "Invalid gateway address."}
    if address.version != 4:
        return {"address": gateway, "reachable": False, "method": "icmp_echo", "error": "Only IPv4 gateway checks are currently supported."}
    command = ["ping", "-n", "1", "-w", "1000", gateway] if platform.system() == "Windows" else ["ping", "-c", "1", "-W", "1", gateway]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=2, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return {"address": gateway, "reachable": False, "method": "icmp_echo", "error": "Ping command unavailable or timed out."}
    return {
        "address": gateway,
        "reachable": result.returncode == 0,
        "method": "icmp_echo",
        "error": None if result.returncode == 0 else "No successful ICMP echo response.",
    }


def _dns_question(domain: str, transaction_id: int) -> bytes:
    labels = domain.rstrip(".").split(".")
    encoded = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"
    return struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0) + encoded + struct.pack("!HH", 1, 1)


def check_dns_server(server: str, domain: str = "example.com") -> dict[str, object]:
    """Check one configured DNS server with a single bounded UDP A-record query."""
    try:
        address = ipaddress.ip_address(server)
    except ValueError:
        return {"server": server, "domain": domain, "resolves": False, "response_code": None, "error": "Invalid DNS server address."}
    if not DOMAIN_PATTERN.fullmatch(domain):
        raise ValueError("Domain must be a valid DNS hostname.")
    transaction_id = secrets.randbelow(65536)
    query = _dns_question(domain, transaction_id)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    destination = (server, 53, 0, 0) if address.version == 6 else (server, 53)
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as client:
            client.settimeout(DNS_TIMEOUT_SECONDS)
            client.sendto(query, destination)
            response, _ = client.recvfrom(4096)
        if len(response) < 12:
            raise OSError("DNS response was shorter than the DNS header.")
        response_id, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", response[:12])
        if response_id != transaction_id or not flags & 0x8000:
            raise OSError("Received a mismatched or non-response DNS packet.")
        response_code = flags & 0x000F
        resolves = response_code == 0 and answers > 0
        return {
            "server": server,
            "domain": domain,
            "resolves": resolves,
            "response_code": response_code,
            "answer_count": answers,
            "error": None if resolves else f"DNS response code {response_code}; answer records: {answers}.",
        }
    except OSError as exc:
        return {"server": server, "domain": domain, "resolves": False, "response_code": None, "error": str(exc)}


def get_network_health(domain: str = "example.com") -> dict[str, object]:
    """Check the configured gateway and each configured DNS server."""
    if not DOMAIN_PATTERN.fullmatch(domain):
        raise ValueError("Domain must be a valid DNS hostname.")
    context = get_network_context()
    gateway = context.get("default_gateway")
    dns_servers = context.get("dns_servers", [])
    gateway_result = check_gateway(gateway) if isinstance(gateway, str) else None
    dns_results = [check_dns_server(server, domain) for server in dns_servers]
    return {
        "available": gateway_result is not None or bool(dns_results),
        "domain": domain,
        "gateway": gateway_result,
        "dns_servers": dns_results,
        "summary": {
            "dns_servers_checked": len(dns_results),
            "dns_servers_resolving": sum(item["resolves"] is True for item in dns_results),
        },
        "limitations": [
            "A failed ICMP response may be caused by firewall policy or filtering; it does not prove the gateway is down.",
            "A DNS check sends one UDP A-record query and does not verify DNSSEC, resolver privacy, or all record types.",
            "Only configured servers are checked; VPN and per-interface DNS policies may change the active resolver.",
            "Checks are read-only and use bounded timeouts. No settings are changed.",
        ],
    }
