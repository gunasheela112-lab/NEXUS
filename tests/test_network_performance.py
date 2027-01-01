"""Tests for network performance measurements."""

import pytest

from app.services import network_performance


def test_performance_calculates_latency_and_loss(monkeypatch):
    values = iter(
        [
            {"reachable": True, "latency_ms": 10.0, "error": None},
            {"reachable": False, "latency_ms": None, "error": "timeout"},
            {"reachable": True, "latency_ms": 20.0, "error": None},
            {"reachable": True, "latency_ms": 30.0, "error": None},
            {"reachable": True, "latency_ms": 40.0, "error": None},
            {"reachable": True, "latency_ms": 50.0, "error": None},
        ]
    )
    monkeypatch.setattr(network_performance, "check_tcp_target", lambda *args: next(values))
    monkeypatch.setattr(network_performance, "sleep", lambda _: None)
    result = network_performance.measure_network_performance(samples=3)
    first, second = result["targets"]
    assert first["packet_loss_percent"] == 33.3
    assert first["average_latency_ms"] == 15.0
    assert second["packet_loss_percent"] == 0.0
    assert second["median_latency_ms"] == 40.0


def test_performance_rejects_invalid_sample_count():
    with pytest.raises(ValueError, match="between 1 and 5"):
        network_performance.measure_network_performance(samples=6)


def test_performance_rejects_invalid_interval():
    with pytest.raises(ValueError, match="between 0 and 1"):
        network_performance.measure_network_performance(interval_seconds=2)


def test_performance_reports_all_failed_samples(monkeypatch):
    monkeypatch.setattr(
        network_performance,
        "check_tcp_target",
        lambda *args: {"reachable": False, "latency_ms": None, "error": "timeout"},
    )
    monkeypatch.setattr(network_performance, "sleep", lambda _: None)
    result = network_performance.measure_network_performance(samples=2)
    assert all(target["packet_loss_percent"] == 100.0 for target in result["targets"])
    assert all(target["average_latency_ms"] is None for target in result["targets"])
