"""Read-only local default-gateway and DNS configuration discovery."""

# ruff: noqa: E501

import platform
import re
import subprocess
from pathlib import Path


def _run(command: list[str]) -> str:
    """Run a fixed, read-only operating-system query with a strict timeout."""
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=3, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout if result.returncode == 0 else ""


def _linux_gateway() -> str | None:
    for line in _run(["ip", "-4", "route", "show", "default"]).splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[0] == "default" and fields[1] == "via":
            return fields[2]
    return None


def _windows_configuration() -> tuple[str | None, list[str]]:
    output = _run(["ipconfig", "/all"])
    gateway = None
    dns_servers: list[str] = []
    reading_dns = False
    for line in output.splitlines():
        label, separator, value = line.partition(":")
        if not separator:
            if reading_dns and line[:1].isspace():
                dns_servers.extend(re.findall(r"(?:\d{1,3}\.){3}\d{1,3}", line))
            else:
                reading_dns = False
            continue
        normalised = re.sub(r"[.\s]", "", label).casefold()
        values = re.findall(r"(?:\d{1,3}\.){3}\d{1,3}", value)
        if normalised.endswith("defaultgateway"):
            if values:
                gateway = values[-1]
            reading_dns = False
        elif normalised.endswith("dnsservers"):
            reading_dns = True
            dns_servers.extend(values)
        else:
            reading_dns = False
    return gateway, list(dict.fromkeys(dns_servers))


def get_network_context() -> dict[str, object]:
    """Return configured gateway and DNS servers without probing or changing them."""
    system = platform.system()
    gateway: str | None = None
    dns_servers: list[str] = []
    if system == "Windows":
        gateway, dns_servers = _windows_configuration()
    elif system == "Linux":
        gateway = _linux_gateway()
        try:
            lines = Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        for line in lines:
            fields = line.split("#", 1)[0].split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                dns_servers.append(fields[1])
    return {
        "platform": system,
        "default_gateway": gateway,
        "dns_servers": list(dict.fromkeys(dns_servers)),
        "available": gateway is not None or bool(dns_servers),
        "limitations": [
            "Values are read from local operating-system configuration; they are not reachability tests.",
            "VPNs, multiple routing tables, virtual adapters, and per-interface DNS policies may affect which settings are active.",
            "No gateway or DNS server is contacted, modified, or verified as trustworthy.",
        ],
    }
