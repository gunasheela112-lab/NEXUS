"""Bounded, read-only TCP discovery for explicitly authorised private IPv4 subnets."""

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

DEFAULT_PORTS = (22, 80, 443, 8080)
MAX_PREFIX_LENGTH = 24
MAX_WORKERS = 32
CONNECT_TIMEOUT_SECONDS = 0.25


def validate_discovery_subnet(value: str) -> ipaddress.IPv4Network:
    """Accept only RFC1918 IPv4 networks with at most 256 addresses."""
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError("Enter a valid IPv4 subnet, such as 192.168.1.0/24.") from exc

    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("Only private IPv4 subnets are supported.")
    if not network.is_private or network.is_loopback or network.is_link_local:
        raise ValueError("Discovery is limited to private RFC1918 IPv4 subnets.")
    if network.prefixlen < MAX_PREFIX_LENGTH:
        raise ValueError("The subnet is too large. Use /24 or a smaller range.")
    return network


def _probe_host(address: str, ports: tuple[int, ...]) -> dict[str, Any] | None:
    """Return a host only when one of the selected TCP ports accepts a connection."""
    open_ports: list[int] = []
    for port in ports:
        try:
            with socket.create_connection(
                (address, port),
                timeout=CONNECT_TIMEOUT_SECONDS,
            ):
                open_ports.append(port)
        except OSError:
            continue

    if not open_ports:
        return None
    return {
        "ip_address": address,
        "open_ports": open_ports,
        "evidence": "TCP connection accepted on at least one discovery port.",
    }


def discover_private_network(
    subnet: str,
    *,
    authorised: bool,
    ports: tuple[int, ...] = DEFAULT_PORTS,
) -> dict[str, Any]:
    """Probe a bounded private subnet after explicit authorisation confirmation."""
    if not authorised:
        raise PermissionError("Confirm that you are authorised to inspect this network.")
    network = validate_discovery_subnet(subnet)
    if not ports or any(port < 1 or port > 65535 for port in ports):
        raise ValueError("Discovery ports must be valid TCP port numbers.")

    hosts = [str(address) for address in network.hosts()]
    discovered: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(_probe_host, address, ports): address
            for address in hosts
        }
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                discovered.append(result)

    discovered.sort(key=lambda item: ipaddress.ip_address(item["ip_address"]))
    return {
        "subnet": str(network),
        "method": "bounded_tcp_connect",
        "ports_checked": list(ports),
        "hosts_checked": len(hosts),
        "count": len(discovered),
        "hosts": discovered,
        "limitations": [
            "Only hosts accepting TCP connections on the selected ports are listed.",
            "Firewalled, sleeping, or filtered devices may not appear.",
            "This is not a complete inventory of every device on the subnet.",
        ],
    }
