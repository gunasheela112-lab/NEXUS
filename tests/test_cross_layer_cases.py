"""Tests for cross-layer investigation case persistence and workflow."""

import json
import sqlite3

import pytest

from app.services.cross_layer_cases import (
    create_cross_layer_case,
    get_cross_layer_case_activity,
    get_cross_layer_case_report,
    list_cross_layer_cases,
    record_cross_layer_case_activity,
    update_cross_layer_case_status,
)


def _snapshot():
    return {
        "available": True,
        "evidence_count": 3,
        "correlation_count": 1,
        "correlations": [{"entity": "198.51.100.20", "sources": ["dns_answer", "lan_discovery"]}],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }


def test_cross_layer_case_saves_snapshot_and_reports_it(tmp_path):
    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic investigation", _snapshot(), db_path=db)
    report = get_cross_layer_case_report(created["id"], db_path=db)
    assert created["status"] == "open"
    assert report["snapshot"]["evidence_count"] == 3
    assert report["snapshot"]["correlations"][0]["entity"] == "198.51.100.20"
    assert report["attack_confirmed"] is False
    assert list_cross_layer_cases(db)["count"] == 1


def test_cross_layer_case_status_and_activity_are_tracked(tmp_path):
    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic investigation", _snapshot(), db_path=db)
    updated = update_cross_layer_case_status(created["id"], "acknowledged", db_path=db)
    note = record_cross_layer_case_activity(
        created["id"], "Reviewed synthetic evidence.", db_path=db
    )
    timeline = get_cross_layer_case_activity(created["id"], db_path=db)
    assert updated["status"] == "acknowledged"
    assert note["detail"] == "Reviewed synthetic evidence."
    assert timeline["count"] == 3


def test_cross_layer_case_activity_rejects_updates_and_deletes(tmp_path):
    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic investigation", _snapshot(), db_path=db)
    with sqlite3.connect(db) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE cross_layer_case_activity SET detail = 'changed' WHERE case_id = ?",
                (created["id"],),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM cross_layer_case_activity WHERE case_id = ?",
                (created["id"],),
            )


def test_cross_layer_case_validates_title_and_evidence(tmp_path):
    db = tmp_path / "nexus.db"
    with pytest.raises(ValueError, match="Title"):
        create_cross_layer_case(" ", _snapshot(), db_path=db)
    with pytest.raises(ValueError, match="evidence"):
        create_cross_layer_case("Empty", {"available": False}, db_path=db)


def test_cross_layer_case_report_omits_unrelated_personal_data(tmp_path):
    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    snapshot["correlations"][0]["entity"] = "203.0.113.44"
    created = create_cross_layer_case("Synthetic case", snapshot, db_path=db)
    report = get_cross_layer_case_report(created["id"], db_path=db)
    rendered = json.dumps(report)
    assert "203.0.113.44" in rendered
    assert "192.168.1.5" not in rendered


def test_cross_layer_case_provenance_matches_saved_snapshot(tmp_path):
    from app.services.cross_layer_cases import verify_cross_layer_case_provenance

    db = tmp_path / "nexus.db"
    snapshot = _snapshot()
    snapshot["source_counts"] = {"dns_answer": 2, "lan_discovery": 1}
    created = create_cross_layer_case("Synthetic provenance case", snapshot, db_path=db)

    result = verify_cross_layer_case_provenance(created["id"], db_path=db)

    assert result["available"] is True
    assert result["status"] == "integrity_match"
    assert result["integrity_match"] is True
    assert result["hash_algorithm"] == "sha256"
    assert result["source_categories_at_capture"] == ["dns_answer", "lan_discovery"]
    assert len(result["original_snapshot_sha256"]) == 64
    assert result["tampering_confirmed"] is False


def test_cross_layer_case_provenance_detects_snapshot_change(tmp_path):
    from app.services.cross_layer_cases import verify_cross_layer_case_provenance

    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic integrity case", _snapshot(), db_path=db)
    with sqlite3.connect(db) as connection:
        connection.execute(
            "UPDATE cross_layer_cases SET snapshot_json = ? WHERE id = ?",
            (json.dumps(_snapshot() | {"evidence_count": 99}), created["id"]),
        )

    result = verify_cross_layer_case_provenance(created["id"], db_path=db)
    assert result["status"] == "integrity_mismatch"
    assert result["integrity_match"] is False
    assert result["tampering_confirmed"] is False


def test_cross_layer_case_provenance_manifest_is_append_only(tmp_path):
    db = tmp_path / "nexus.db"
    created = create_cross_layer_case("Synthetic immutable manifest", _snapshot(), db_path=db)
    with sqlite3.connect(db) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE cross_layer_case_provenance SET snapshot_sha256 = 'changed' "
                "WHERE case_id = ?",
                (created["id"],),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM cross_layer_case_provenance WHERE case_id = ?",
                (created["id"],),
            )


def test_legacy_cross_layer_case_has_no_retroactive_provenance(tmp_path):
    from app.services.cross_layer_cases import verify_cross_layer_case_provenance

    db = tmp_path / "nexus.db"
    with sqlite3.connect(db) as connection:
        connection.execute(
            """CREATE TABLE cross_layer_cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL,
                notes TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, snapshot_json TEXT NOT NULL
            )"""
        )
        connection.execute(
            """INSERT INTO cross_layer_cases
            (title, notes, status, created_at, updated_at, snapshot_json)
            VALUES ('Legacy synthetic case', '', 'open', '2027-01-01', '2027-01-01', ?)""",
            (json.dumps(_snapshot()),),
        )

    result = verify_cross_layer_case_provenance(1, db_path=db)
    assert result["available"] is False
    assert result["status"] == "provenance_unavailable"
