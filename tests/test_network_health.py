"""Tests for bounded gateway and DNS health checks."""

# ruff: noqa: E501

import socket
import struct
from types import SimpleNamespace

import pytest

from app.services import network_health


def test_gateway_success(monkeypatch):
    monkeypatch.setattr(network_health.platform, "system", lambda: "Linux")
    monkeypatch.setattr(network_health.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=0))
    result = network_health.check_gateway("192.168.1.1")
    assert result["reachable"] is True
    assert result["method"] == "icmp_echo"


def test_gateway_invalid_address():
    assert network_health.check_gateway("not-an-ip")["reachable"] is False


def test_gateway_ping_timeout(monkeypatch):
    monkeypatch.setattr(network_health.platform, "system", lambda: "Linux")
    def timeout(*args, **kwargs):
        raise network_health.subprocess.TimeoutExpired("ping", 2)
    monkeypatch.setattr(network_health.subprocess, "run", timeout)
    assert network_health.check_gateway("192.168.1.1")["reachable"] is False


def test_dns_success(monkeypatch):
    class FakeSocket:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def settimeout(self, value):
            assert value == network_health.DNS_TIMEOUT_SECONDS
        def sendto(self, payload, destination):
            self.transaction_id = struct.unpack("!H", payload[:2])[0]
        def recvfrom(self, size):
            return struct.pack("!HHHHHH", self.transaction_id, 0x8180, 1, 1, 0, 0), ("1.1.1.1", 53)
    monkeypatch.setattr(network_health.socket, "socket", lambda *args: FakeSocket())
    result = network_health.check_dns_server("1.1.1.1")
    assert result["resolves"] is True
    assert result["answer_count"] == 1


def test_dns_timeout(monkeypatch):
    class FakeSocket:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def settimeout(self, value):
            pass
        def sendto(self, payload, destination):
            pass
        def recvfrom(self, size):
            raise TimeoutError("timed out")
    monkeypatch.setattr(network_health.socket, "socket", lambda *args: FakeSocket())
    assert network_health.check_dns_server("8.8.8.8")["resolves"] is False


def test_dns_rejects_invalid_domain():
    with pytest.raises(ValueError, match="valid DNS hostname"):
        network_health.check_dns_server("1.1.1.1", "bad domain")


def test_network_health_uses_configured_context(monkeypatch):
    monkeypatch.setattr(network_health, "get_network_context", lambda: {
        "default_gateway": None, "dns_servers": ["1.1.1.1"]
    })
    monkeypatch.setattr(network_health, "check_dns_server", lambda server, domain: {
        "server": server, "domain": domain, "resolves": True
    })
    result = network_health.get_network_health()
    assert result["gateway"] is None
    assert result["summary"]["dns_servers_resolving"] == 1
