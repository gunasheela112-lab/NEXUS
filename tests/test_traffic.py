"""Tests for network traffic snapshot comparison."""

from app.services.traffic import compare_network_snapshots


def make_snapshot(snapshot_id, interfaces):
    return {
        "id": snapshot_id,
        "timestamp": f"2027-01-01T00:0{snapshot_id}:00+00:00",
        "interfaces": interfaces,
    }


def test_traffic_comparison_calculates_counter_deltas() -> None:
    snapshots = [
        make_snapshot(2, [{"name": "Ethernet", "traffic": {
            "bytes_sent": 150, "bytes_received": 300,
            "packets_sent": 15, "packets_received": 30,
        }}]),
        make_snapshot(1, [{"name": "Ethernet", "traffic": {
            "bytes_sent": 100, "bytes_received": 200,
            "packets_sent": 10, "packets_received": 20,
        }}]),
    ]

    result = compare_network_snapshots(snapshots)

    assert result["available"] is True
    assert result["from_snapshot_id"] == 1
    assert result["to_snapshot_id"] == 2
    assert result["interfaces"][0]["deltas"] == {
        "bytes_sent": 50, "bytes_received": 100,
        "packets_sent": 5, "packets_received": 10,
    }


def test_counter_reset_is_reported_without_negative_delta() -> None:
    snapshots = [
        make_snapshot(2, [{"name": "Ethernet", "traffic": {
            "bytes_sent": 5, "bytes_received": 250,
            "packets_sent": 12, "packets_received": 25,
        }}]),
        make_snapshot(1, [{"name": "Ethernet", "traffic": {
            "bytes_sent": 100, "bytes_received": 200,
            "packets_sent": 10, "packets_received": 20,
        }}]),
    ]

    result = compare_network_snapshots(snapshots)
    interface = result["interfaces"][0]

    assert interface["deltas"]["bytes_sent"] is None
    assert interface["counter_resets"] == ["bytes_sent"]
    assert interface["deltas"]["bytes_received"] == 50


def test_new_interface_is_reported_without_inventing_delta() -> None:
    snapshots = [
        make_snapshot(2, [{"name": "Wi-Fi", "traffic": {"bytes_sent": 20}}]),
        make_snapshot(1, [{"name": "Ethernet", "traffic": {"bytes_sent": 10}}]),
    ]

    result = compare_network_snapshots(snapshots)

    assert result["interfaces"][0]["status"] == "new_interface"
    assert result["interfaces"][0]["deltas"]["bytes_sent"] is None


def test_comparison_requires_two_snapshots() -> None:
    result = compare_network_snapshots([make_snapshot(1, [])])

    assert result["available"] is False
    assert result["interfaces"] == []
