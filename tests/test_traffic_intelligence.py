"""Tests for historical traffic intelligence."""

import pytest

from app.services.traffic_intelligence import analyse_traffic_intelligence


def snapshot(identifier, timestamp, traffic, speed=100):
    return {
        "id": identifier,
        "timestamp": timestamp,
        "interfaces": [{
            "name": "Ethernet",
            "is_up": True,
            "speed_mbps": speed,
            "traffic": traffic,
        }],
    }


def test_traffic_rates_and_utilisation():
    old = snapshot(1, "2027-01-01T00:00:00+00:00", {
        "bytes_sent": 0, "bytes_received": 0, "packets_sent": 0,
        "packets_received": 0, "errors_in": 0, "errors_out": 0,
        "drops_in": 0, "drops_out": 0,
    })
    new = snapshot(2, "2027-01-01T00:00:10+00:00", {
        "bytes_sent": 100_000_000, "bytes_received": 50_000_000,
        "packets_sent": 100, "packets_received": 50,
        "errors_in": 0, "errors_out": 0, "drops_in": 0, "drops_out": 0,
    })
    result = analyse_traffic_intelligence([new, old])
    item = result["interfaces"][0]
    assert item["sent_mbps"] == 80.0
    assert item["received_mbps"] == 40.0
    assert item["utilisation_percent"] == 80.0
    assert "high_interface_utilisation" in item["signals"]


def test_error_and_drop_growth_are_reported():
    old = snapshot(1, "2027-01-01T00:00:00+00:00", {
        "bytes_sent": 10, "bytes_received": 10, "packets_sent": 1,
        "packets_received": 1, "errors_in": 0, "errors_out": 0,
        "drops_in": 0, "drops_out": 0,
    })
    new = snapshot(2, "2027-01-01T00:00:05+00:00", {
        "bytes_sent": 20, "bytes_received": 20, "packets_sent": 2,
        "packets_received": 2, "errors_in": 1, "errors_out": 0,
        "drops_in": 2, "drops_out": 0,
    })
    result = analyse_traffic_intelligence([new, old])
    assert "interface_errors_increased" in result["interfaces"][0]["signals"]
    assert "interface_drops_increased" in result["interfaces"][0]["signals"]


def test_counter_reset_is_not_used_as_negative_rate():
    old = snapshot(1, "2027-01-01T00:00:00+00:00", {
        "bytes_sent": 100, "bytes_received": 100,
    })
    new = snapshot(2, "2027-01-01T00:00:05+00:00", {
        "bytes_sent": 10, "bytes_received": 200,
    })
    result = analyse_traffic_intelligence([new, old])
    item = result["interfaces"][0]
    assert item["sent_mbps"] is None
    assert item["received_mbps"] == 0.0
    assert "bytes_sent" in item["counter_resets"]


def test_requires_two_increasing_snapshots():
    result = analyse_traffic_intelligence([])
    assert result["available"] is False
    with pytest.raises(ValueError):
        analyse_traffic_intelligence([], utilisation_warning_percent=0)


def test_invalid_timestamp_interval_is_unavailable():
    old = snapshot(1, "2027-01-01T00:00:00+00:00", {})
    new = snapshot(2, "2027-01-01T00:00:00+00:00", {})
    assert analyse_traffic_intelligence([new, old])["available"] is False
