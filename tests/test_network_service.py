"""Tests for local network interface discovery and statistics."""

import socket
from types import SimpleNamespace

import psutil

from app.services.network import get_network_interfaces


def test_get_network_interfaces_includes_status_addresses_and_traffic(monkeypatch) -> None:
    monkeypatch.setattr(
        psutil,
        "net_if_stats",
        lambda: {
            "Ethernet": SimpleNamespace(isup=True, speed=1000, mtu=1500),
        },
    )
    monkeypatch.setattr(
        psutil,
        "net_if_addrs",
        lambda: {
            "Ethernet": [
                SimpleNamespace(
                    family=socket.AF_INET,
                    address="192.168.1.10",
                    netmask="255.255.255.0",
                    broadcast="192.168.1.255",
                ),
                SimpleNamespace(
                    family=getattr(psutil, "AF_LINK", getattr(socket, "AF_PACKET", -1)),
                    address="00:11:22:33:44:55",
                    netmask=None,
                    broadcast=None,
                ),
            ]
        },
    )
    monkeypatch.setattr(
        psutil,
        "net_io_counters",
        lambda pernic: {
            "Ethernet": SimpleNamespace(
                bytes_sent=1200,
                bytes_recv=3400,
                packets_sent=12,
                packets_recv=34,
                errin=1,
                errout=2,
                dropin=3,
                dropout=4,
            )
        },
    )

    result = get_network_interfaces()

    assert result == [
        {
            "name": "Ethernet",
            "mac_address": "00:11:22:33:44:55",
            "is_up": True,
            "speed_mbps": 1000,
            "mtu": 1500,
            "addresses": [
                {
                    "family": "IPv4",
                    "address": "192.168.1.10",
                    "netmask": "255.255.255.0",
                    "broadcast": "192.168.1.255",
                }
            ],
            "traffic": {
                "bytes_sent": 1200,
                "bytes_received": 3400,
                "packets_sent": 12,
                "packets_received": 34,
                "errors_in": 1,
                "errors_out": 2,
                "drops_in": 3,
                "drops_out": 4,
            },
        }
    ]
