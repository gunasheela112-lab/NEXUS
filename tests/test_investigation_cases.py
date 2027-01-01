"""Tests for persistent investigation case tracking."""

import pytest

from app.services.discovery_history import record_discovery_observation
from app.services.investigation_cases import (
    create_investigation_case,
    list_investigation_cases,
    update_investigation_case_status,
)


def _record_scan(database) -> None:
    record_discovery_observation(
        {
            "subnet": "192.168.1.0/24",
            "hosts_checked": 254,
            "hosts": [{"ip_address": "192.168.1.10", "open_ports": [443]}],
        },
        database,
    )


def test_create_case_captures_report_snapshot(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    _record_scan(database)

    case = create_investigation_case("  Review new web host  ", "  Check ownership  ", database)
    result = list_investigation_cases(database)

    assert case["title"] == "Review new web host"
    assert case["status"] == "open"
    assert case["scan_id"] == 1
    assert result["count"] == 1
    assert result["cases"][0]["report"]["scan"]["subnet"] == "192.168.1.0/24"


def test_case_requires_completed_discovery(tmp_path) -> None:
    with pytest.raises(ValueError, match="authorised LAN discovery scan"):
        create_investigation_case("No evidence yet", db_path=tmp_path / "missing.db")


def test_case_status_transitions_are_explicit(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    _record_scan(database)
    case = create_investigation_case("Review host", db_path=database)

    updated = update_investigation_case_status(case["id"], "acknowledged", database)

    assert updated["status"] == "acknowledged"
    assert list_investigation_cases(database)["cases"][0]["status"] == "acknowledged"


def test_invalid_status_is_rejected(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    _record_scan(database)
    case = create_investigation_case("Review host", db_path=database)

    with pytest.raises(ValueError, match="Status must be"):
        update_investigation_case_status(case["id"], "blocked", database)


def test_missing_case_returns_not_found(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    _record_scan(database)
    create_investigation_case("Existing case", db_path=database)

    with pytest.raises(LookupError, match="not found"):
        update_investigation_case_status(999, "resolved", database)
