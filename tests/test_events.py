"""Tests for explainable network change event detection."""

from app.services.events import detect_network_events


def snapshot(snapshot_id, interfaces):
    return {
        "id": snapshot_id,
        "timestamp": f"2027-01-01T00:0{snapshot_id}:00Z",
        "interfaces": interfaces,
    }


def test_detects_added_removed_and_status_changed_interfaces() -> None:
    result = detect_network_events(
        [
            {
                "id": 2,
                "timestamp": "now",
                "interfaces": [
                    {"name": "Ethernet", "is_up": False, "traffic": {}},
                    {"name": "Wi-Fi", "is_up": True, "traffic": {}},
                ],
            },
            {
                "id": 1,
                "timestamp": "before",
                "interfaces": [
                    {"name": "Ethernet", "is_up": True, "traffic": {}},
                    {"name": "VPN", "is_up": True, "traffic": {}},
                ],
            },
        ]
    )

    types = {(event["type"], event["interface"]) for event in result["events"]}
    assert ("interface_added", "Wi-Fi") in types
    assert ("interface_removed", "VPN") in types
    assert ("interface_status_changed", "Ethernet") in types
    down_event = next(
        event for event in result["events"]
        if event["type"] == "interface_status_changed"
    )
    assert down_event["severity"] == "warning"


def test_detects_counter_reset_without_claiming_an_attack() -> None:
    result = detect_network_events(
        [
            {
                "id": 2,
                "timestamp": "now",
                "interfaces": [
                    {"name": "Ethernet", "is_up": True, "traffic": {"bytes_sent": 2}}
                ],
            },
            {
                "id": 1,
                "timestamp": "before",
                "interfaces": [
                    {"name": "Ethernet", "is_up": True, "traffic": {"bytes_sent": 100}}
                ],
            },
        ]
    )

    assert result["events"][0]["type"] == "counter_reset"
    assert result["events"][0]["counter"] == "bytes_sent"
    assert "reset" in result["events"][0]["message"]


def test_event_detection_requires_two_snapshots() -> None:
    result = detect_network_events(
        [{"id": 1, "timestamp": "now", "interfaces": []}]
    )

    assert result["available"] is False
    assert result["events"] == []
