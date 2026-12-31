"""Read-only network interface discovery."""

import socket

import psutil


def get_network_interfaces() -> list[dict[str, object]]:
    """Return local interface status and IPv4/IPv6 address information."""
    interface_stats = psutil.net_if_stats()
    interfaces: list[dict[str, object]] = []

    for name, addresses in psutil.net_if_addrs().items():
        ip_addresses = [
            {
                "family": "IPv4" if address.family == socket.AF_INET else "IPv6",
                "address": address.address,
                "netmask": address.netmask,
                "broadcast": address.broadcast,
            }
            for address in addresses
            if address.family in (socket.AF_INET, socket.AF_INET6)
        ]
        stats = interface_stats.get(name)
        interfaces.append(
            {
                "name": name,
                "is_up": stats.isup if stats else False,
                "addresses": ip_addresses,
            }
        )

    return interfaces
