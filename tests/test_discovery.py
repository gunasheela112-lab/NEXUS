"""Tests for bounded, authorised private network discovery."""

import socket

import pytest

from app.services import discovery


def test_requires_explicit_authorisation() -> None:
    with pytest.raises(PermissionError):
        discovery.discover_private_network("192.168.1.0/24", authorised=False)


@pytest.mark.parametrize(
    "subnet",
    [
        "8.8.8.0/24",
        "192.168.0.0/23",
        "127.0.0.0/24",
        "169.254.1.0/24",
        "2001:db8::/64",
        "not-a-subnet",
    ],
)
def test_rejects_invalid_or_unsafe_subnets(subnet: str) -> None:
    with pytest.raises(ValueError):
        discovery.validate_discovery_subnet(subnet)


def test_rejects_invalid_ports() -> None:
    with pytest.raises(ValueError):
        discovery.discover_private_network(
            "192.168.1.0/30",
            authorised=True,
            ports=(0, 70000),
        )


def test_discovers_only_hosts_accepting_selected_tcp_ports(monkeypatch) -> None:
    def fake_connection(address, timeout):
        host, port = address
        if host == "192.168.1.1" and port == 80:
            return object()
        raise OSError("connection refused")

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def connection_factory(address, timeout):
        fake_connection(address, timeout)
        return FakeConnection()

    monkeypatch.setattr(discovery.socket, "create_connection", connection_factory)

    result = discovery.discover_private_network(
        "192.168.1.0/30",
        authorised=True,
        ports=(80,),
    )

    assert result["hosts_checked"] == 2
    assert result["count"] == 1
    assert result["hosts"][0]["ip_address"] == "192.168.1.1"
    assert result["hosts"][0]["open_ports"] == [80]
    assert result["method"] == "bounded_tcp_connect"
