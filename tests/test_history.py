"""Tests for SQLite-backed network monitoring history."""

from app.services.history import get_network_snapshots, save_network_snapshot


def test_save_and_read_network_snapshot(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    interfaces = [{"name": "Ethernet", "is_up": True, "traffic": {"bytes_sent": 100}}]

    saved = save_network_snapshot(interfaces, database)
    history = get_network_snapshots(db_path=database)

    assert saved["id"] == 1
    assert saved["interfaces"] == interfaces
    assert len(history) == 1
    assert history[0]["id"] == 1
    assert history[0]["timestamp"] == saved["timestamp"]
    assert history[0]["interfaces"] == interfaces


def test_snapshot_history_returns_newest_first_and_respects_limit(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    save_network_snapshot([{"name": "first"}], database)
    save_network_snapshot([{"name": "second"}], database)

    history = get_network_snapshots(limit=1, db_path=database)

    assert len(history) == 1
    assert history[0]["interfaces"] == [{"name": "second"}]


def test_missing_database_returns_empty_history(tmp_path) -> None:
    assert get_network_snapshots(db_path=tmp_path / "missing.db") == []
