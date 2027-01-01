"""Tests for historical traffic behaviour baselines."""

from app.services.traffic_behaviour import analyse_traffic_behaviour


def snap(identifier, seconds, sent, received):
    return {
        "id": identifier,
        "timestamp": f"2027-01-01T00:00:{seconds:02d}+00:00",
        "interfaces": [{
            "name": "Ethernet",
            "speed_mbps": 1000,
            "traffic": {
                "bytes_sent": sent,
                "bytes_received": received,
                "packets_sent": 1,
                "packets_received": 1,
                "errors_in": 0,
                "errors_out": 0,
                "drops_in": 0,
                "drops_out": 0,
            },
        }],
    }


def test_requires_enough_history():
    result = analyse_traffic_behaviour([snap(2, 10, 10, 10), snap(1, 0, 0, 0)])
    assert result["available"] is False


def test_detects_unusual_traffic_growth_against_prior_samples():
    snapshots = [
        snap(6, 50, 2_000_000_000, 2_000_000_000),
        snap(5, 40, 990_000_000, 990_000_000),
        snap(4, 30, 980_000_000, 980_000_000),
        snap(3, 20, 970_000_000, 970_000_000),
        snap(2, 10, 960_000_000, 960_000_000),
        snap(1, 0, 950_000_000, 950_000_000),
    ]
    result = analyse_traffic_behaviour(snapshots, minimum_samples=3)
    item = result["interfaces"][0]
    assert item["sent"]["sufficient_history"] is True
    assert item["sent"]["deviation_detected"] is True
    assert "unusual_sent_traffic_growth" in item["deviations"]


def test_invalid_minimum_samples_rejected():
    try:
        analyse_traffic_behaviour([], minimum_samples=1)
    except ValueError as exc:
        assert "between 2 and 20" in str(exc)
    else:
        raise AssertionError("Expected invalid minimum sample count to fail")


def test_baseline_excludes_latest_interval():
    snapshots = [
        snap(5, 40, 500_000_000, 500_000_000),
        snap(4, 30, 490_000_000, 490_000_000),
        snap(3, 20, 480_000_000, 480_000_000),
        snap(2, 10, 470_000_000, 470_000_000),
        snap(1, 0, 460_000_000, 460_000_000),
    ]
    result = analyse_traffic_behaviour(snapshots, minimum_samples=3)
    assert result["interfaces"][0]["sent"]["baseline_samples"] == 3



def test_detects_directional_traffic_imbalance_with_sufficient_volume():
    snapshots = [
        snap(6, 50, 2_400_000_000, 105_000_000),
        snap(5, 40, 2_300_000_000, 104_000_000),
        snap(4, 30, 2_200_000_000, 103_000_000),
        snap(3, 20, 2_100_000_000, 102_000_000),
        snap(2, 10, 2_000_000_000, 101_000_000),
        snap(1, 0, 1_900_000_000, 100_000_000),
    ]
    result = analyse_traffic_behaviour(snapshots, minimum_samples=3)
    imbalance = result["interfaces"][0]["directional_imbalance"]
    assert imbalance["detected"] is True
    assert imbalance["dominant_direction"] == "sent"
    assert "directional_traffic_imbalance" in result["interfaces"][0]["deviations"]

def test_small_traffic_volume_does_not_trigger_imbalance():
    snapshots = [
        snap(6, 50, 2_000, 100),
        snap(5, 40, 1_990, 90),
        snap(4, 30, 1_980, 80),
        snap(3, 20, 1_970, 70),
        snap(2, 10, 1_960, 60),
        snap(1, 0, 1_950, 50),
    ]
    result = analyse_traffic_behaviour(snapshots, minimum_samples=3)
    assert result["interfaces"][0]["directional_imbalance"]["detected"] is False
