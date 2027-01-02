"""Tests for opt-in local network-integrity assessment history."""

import pytest

from app.services.network_integrity_history import (
    get_network_integrity_history,
    record_network_integrity_assessment,
)


def test_integrity_assessment_is_saved_and_returned(tmp_path):
    database = tmp_path / "nexus.db"
    observations = [
        {
            "observation_type": "arp_binding",
            "ip_address": "192.0.2.10",
            "mac_address": "02:00:00:00:00:01",
        },
        {
            "observation_type": "arp_binding",
            "ip_address": "192.0.2.10",
            "mac_address": "02:00:00:00:00:02",
        },
    ]

    saved = record_network_integrity_assessment(
        observations,
        db_path=database,
    )
    history = get_network_integrity_history(db_path=database)

    assert saved["assessment"]["finding_count"] == 1
    assert saved["storage"] == "local_sqlite_opt_in"
    assert history["count"] == 1
    assert history["assessments"][0]["assessment_id"] == saved["assessment_id"]
    assert history["assessments"][0]["assessment"]["attack_confirmed"] is False


def test_integrity_history_is_unavailable_before_first_save(tmp_path):
    result = get_network_integrity_history(db_path=tmp_path / "missing.db")

    assert result == {"available": False, "assessments": [], "count": 0}


def test_integrity_history_limit_is_bounded():
    with pytest.raises(ValueError, match="between 1 and 100"):
        get_network_integrity_history(limit=101)
