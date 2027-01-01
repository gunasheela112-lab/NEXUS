"""Tests for persistent network health check history."""

from app.services.health_history import get_health_check_history, record_health_check


def test_health_history_summarises_availability_and_latency(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    record_health_check(
        [
            {"name": "Gateway", "reachable": True, "latency_ms": 10.0},
            {"name": "Public DNS", "reachable": False, "latency_ms": None},
        ],
        database,
    )
    record_health_check(
        [
            {"name": "Gateway", "reachable": True, "latency_ms": 20.0},
            {"name": "Public DNS", "reachable": True, "latency_ms": 30.0},
        ],
        database,
    )

    result = get_health_check_history(db_path=database)
    targets = {target["name"]: target for target in result["targets"]}

    assert result["count"] == 2
    assert targets["Gateway"]["availability_percent"] == 100.0
    assert targets["Gateway"]["average_latency_ms"] == 15.0
    assert targets["Public DNS"]["availability_percent"] == 50.0
    assert targets["Public DNS"]["latest_reachable"] is True


def test_health_history_handles_missing_database(tmp_path) -> None:
    result = get_health_check_history(db_path=tmp_path / "missing.db")

    assert result == {"available": False, "runs": [], "targets": []}


def test_health_history_respects_limit(tmp_path) -> None:
    database = tmp_path / "nexus.db"
    for latency in (5.0, 10.0, 15.0):
        record_health_check(
            [{"name": "Gateway", "reachable": True, "latency_ms": latency}],
            database,
        )

    result = get_health_check_history(limit=2, db_path=database)

    assert result["count"] == 2
    assert [run["checks"][0]["latency_ms"] for run in result["runs"]] == [15.0, 10.0]
