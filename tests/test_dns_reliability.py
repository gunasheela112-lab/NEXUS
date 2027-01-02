"""Tests for DNS resolver reliability trends."""

from app.services.dns_reliability import analyse_dns_resolver_reliability
from app.services.dns_intelligence import record_dns_query_events


def _event(second, code, resolver="192.0.2.53"):
    minute, sec = divmod(second, 60)
    return {
        "query_name": "service.example.test",
        "query_type": "A",
        "response_code": code,
        "resolver_ip": resolver,
        "response_ips": [],
        "queried_at": f"2027-01-01T00:{minute:02d}:{sec:02d}Z",
        "source": "synthetic_test",
    }


def test_reports_resolver_code_counts_and_separates_nxdomain(tmp_path):
    db = tmp_path / "nexus.db"
    record_dns_query_events(
        [_event(i, code) for i, code in enumerate(
            ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT"]
        )],
        db,
    )
    result = analyse_dns_resolver_reliability(db_path=str(db), window_seconds=300)
    report = result["resolvers"][0]["current_window"]
    assert report["query_count"] == 5
    assert report["successful_responses"] == 1
    assert report["negative_responses"] == 1
    assert report["resolver_errors"] == 3
    assert report["resolver_error_rate_percent"] == 60.0


def test_detects_error_rate_increase_between_adjacent_windows(tmp_path):
    db = tmp_path / "nexus.db"
    events = [_event(i, "NOERROR") for i in range(6)]
    events += [_event(360 + i, "SERVFAIL") for i in range(6)]
    record_dns_query_events(events, db)
    result = analyse_dns_resolver_reliability(db_path=str(db), window_seconds=300)
    assert result["finding_count"] == 1
    assert result["findings"][0]["signal"] == "dns_resolver_error_rate_increased"
    assert result["findings"][0]["change_percentage_points"] == 100.0
    assert result["findings"][0]["attack_confirmed"] is False


def test_sparse_previous_window_is_not_labelled_healthy(tmp_path):
    db = tmp_path / "nexus.db"
    record_dns_query_events([_event(i, "NOERROR") for i in range(3)], db)
    result = analyse_dns_resolver_reliability(db_path=str(db), window_seconds=300)
    assert result["resolvers"][0]["comparison_status"] == "insufficient_samples"
    assert result["resolvers"][0]["error_rate_change_percentage_points"] is None


def test_empty_history_returns_no_findings(tmp_path):
    result = analyse_dns_resolver_reliability(db_path=str(tmp_path / "missing.db"))
    assert result["events_analysed"] == 0
    assert result["findings"] == []


def test_invalid_limits_are_rejected(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        analyse_dns_resolver_reliability(limit=0, db_path=str(tmp_path / "nexus.db"))
    with pytest.raises(ValueError):
        analyse_dns_resolver_reliability(window_seconds=30, db_path=str(tmp_path / "nexus.db"))
