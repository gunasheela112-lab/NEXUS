"""Read-only network interface discovery and statistics."""

import socket

import psutil


def get_network_interfaces() -> list[dict[str, object]]:
    """Return local interface status, addresses, and traffic counters."""
    interface_stats = psutil.net_if_stats()
    interface_counters = psutil.net_io_counters(pernic=True)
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
        counters = interface_counters.get(name)

        interfaces.append(
            {
                "name": name,
                "is_up": stats.isup if stats else False,
                "speed_mbps": stats.speed if stats else 0,
                "mtu": stats.mtu if stats else 0,
                "addresses": ip_addresses,
                "traffic": {
                    "bytes_sent": counters.bytes_sent if counters else 0,
                    "bytes_received": counters.bytes_recv if counters else 0,
                    "packets_sent": counters.packets_sent if counters else 0,
                    "packets_received": counters.packets_recv if counters else 0,
                    "errors_in": counters.errin if counters else 0,
                    "errors_out": counters.errout if counters else 0,
                    "drops_in": counters.dropin if counters else 0,
                    "drops_out": counters.dropout if counters else 0,
                },
            }
        )

    return interfaces
