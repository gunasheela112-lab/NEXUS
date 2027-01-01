"""Opt-in periodic network health monitoring worker."""

import asyncio
import logging
import os

from app.services.connectivity import get_connectivity_checks
from app.services.alerts import evaluate_health_alerts
from app.services.health_history import record_health_check

LOGGER = logging.getLogger(__name__)
DEFAULT_INTERVAL_SECONDS = 60


def monitoring_enabled() -> bool:
    """Return whether periodic monitoring was explicitly enabled by configuration."""
    return os.getenv("NEXUS_MONITORING_ENABLED", "false").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def monitoring_interval_seconds() -> int:
    """Return a bounded monitoring interval from environment configuration."""
    raw_value = os.getenv("NEXUS_MONITORING_INTERVAL_SECONDS", str(DEFAULT_INTERVAL_SECONDS))
    try:
        value = int(raw_value)
    except ValueError:
        return DEFAULT_INTERVAL_SECONDS
    return min(max(value, 15), 86400)


async def run_monitoring_loop(
    stop_event: asyncio.Event,
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS,
) -> None:
    """Run bounded connectivity checks until the application requests shutdown."""
    while not stop_event.is_set():
        try:
            checks = await asyncio.to_thread(get_connectivity_checks)
            await asyncio.to_thread(record_health_check, checks)
            await asyncio.to_thread(evaluate_health_alerts, checks)
        except Exception:
            LOGGER.exception("NEXUS scheduled health check failed")
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval_seconds)
        except TimeoutError:
            continue


async def start_monitoring_worker() -> tuple[asyncio.Event, asyncio.Task[None]] | None:
    """Start one in-process worker only when explicitly enabled."""
    if not monitoring_enabled():
        return None
    stop_event = asyncio.Event()
    task = asyncio.create_task(
        run_monitoring_loop(stop_event, monitoring_interval_seconds()),
        name="nexus-health-monitor",
    )
    return stop_event, task
