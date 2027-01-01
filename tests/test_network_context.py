"""Tests for local gateway and DNS configuration discovery."""

from app.services import network_context


def test_windows_configuration_extracts_gateway_and_dns(monkeypatch):
    output = """
   Default Gateway . . . . . . . . . : 192.168.1.1
   DNS Servers . . . . . . . . . . . : 192.168.1.1
                                       1.1.1.1
"""
    monkeypatch.setattr(network_context, "_run", lambda command: output)
    gateway, dns = network_context._windows_configuration()
    assert gateway == "192.168.1.1"
    assert dns == ["192.168.1.1", "1.1.1.1"]


def test_linux_context_reads_gateway_and_dns(monkeypatch, tmp_path):
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 10.0.0.1\nnameserver 1.1.1.1\n", encoding="utf-8")
    monkeypatch.setattr(network_context.platform, "system", lambda: "Linux")
    monkeypatch.setattr(network_context, "_linux_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(network_context, "Path", lambda value: resolv)
    result = network_context.get_network_context()
    assert result["default_gateway"] == "10.0.0.1"
    assert result["dns_servers"] == ["10.0.0.1", "1.1.1.1"]
    assert result["available"] is True


def test_unsupported_platform_returns_clear_unavailable_context(monkeypatch):
    monkeypatch.setattr(network_context.platform, "system", lambda: "Darwin")
    result = network_context.get_network_context()
    assert result["available"] is False
    assert result["default_gateway"] is None
    assert result["dns_servers"] == []
    assert result["limitations"]
