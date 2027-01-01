"""Bounded, read-only TCP connectivity checks."""

# Ruff I001 is disabled here because this mixed module/from import pair is
# intentionally ordered to keep the standard-library imports together.
# ruff: noqa: I001

from socket import create_connection
from time import perf_counter


TARGETS = (
    {"name": "Cloudflare", "host": "1.1.1.1", "port": 443},
    {"name": "Google DNS", "host": "8.8.8.8", "port": 53},
)


def check_tcp_target(host: str, port: int, timeout: float = 2.0) -> dict[str, object]:
    """Check whether a TCP connection can be established within the timeout."""
    started = perf_counter()
    try:
        with create_connection((host, port), timeout=timeout):
            elapsed_ms = round((perf_counter() - started) * 1000, 2)
        return {
            "host": host,
            "port": port,
            "reachable": True,
            "latency_ms": elapsed_ms,
            "error": None,
        }
    except OSError as exc:
        return {
            "host": host,
            "port": port,
            "reachable": False,
            "latency_ms": None,
            "error": str(exc),
        }


def get_connectivity_checks() -> list[dict[str, object]]:
    """Check a small set of public TCP endpoints without sending application data."""
    results = []
    for target in TARGETS:
        result = check_tcp_target(target["host"], target["port"])
        results.append({"name": target["name"], **result})
    return results
