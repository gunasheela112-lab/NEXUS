"""Tests for opt-in periodic health monitoring configuration and worker."""

import asyncio
import threading

from app.services import monitoring


def test_monitoring_is_disabled_by_default(monkeypatch) -> None:
    monkeypatch.delenv("NEXUS_MONITORING_ENABLED", raising=False)

    assert monitoring.monitoring_enabled() is False


def test_monitoring_requires_explicit_enablement(monkeypatch) -> None:
    monkeypatch.setenv("NEXUS_MONITORING_ENABLED", "true")

    assert monitoring.monitoring_enabled() is True


def test_monitoring_interval_is_bounded(monkeypatch) -> None:
    monkeypatch.setenv("NEXUS_MONITORING_INTERVAL_SECONDS", "2")
    assert monitoring.monitoring_interval_seconds() == 15

    monkeypatch.setenv("NEXUS_MONITORING_INTERVAL_SECONDS", "999999")
    assert monitoring.monitoring_interval_seconds() == 86400

    monkeypatch.setenv("NEXUS_MONITORING_INTERVAL_SECONDS", "invalid")
    assert monitoring.monitoring_interval_seconds() == 60


def test_worker_records_health_and_stops(monkeypatch) -> None:
    recorded = threading.Event()
    monkeypatch.setattr(monitoring, "get_connectivity_checks", lambda: [{"name": "test"}])
    monkeypatch.setattr(
        monitoring,
        "record_health_check",
        lambda checks: recorded.set(),
    )

    async def run() -> None:
        stop_event = asyncio.Event()
        task = asyncio.create_task(monitoring.run_monitoring_loop(stop_event, 60))
        completed = await asyncio.to_thread(recorded.wait, 2)
        stop_event.set()
        await asyncio.wait_for(task, timeout=2)
        assert completed is True

    asyncio.run(run())
