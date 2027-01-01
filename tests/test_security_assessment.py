"""Tests for transparent network security assessment."""

from app.services.security_assessment import assess_network_events


def test_new_host_is_informational_not_an_attack() -> None:
    result = assess_network_events([
        {"type": "host_newly_observed", "ip_address": "192.168.1.20",
         "message": "Host responded during the latest scan."}
    ])
    assert result["attack_confirmed"] is False
    assert result["findings"][0]["risk_level"] == "informational"
    assert result["findings"][0]["confidence"] == "high"


def test_new_remote_access_port_is_flagged_for_review() -> None:
    result = assess_network_events([
        {"type": "host_ports_changed", "ip_address": "192.168.1.30",
         "added_ports": [3389], "no_longer_responding_ports": []}
    ])
    finding = result["findings"][0]
    assert finding["risk_level"] == "review"
    assert finding["confidence"] == "moderate"
    assert "3389" in finding["evidence"][0]
    assert result["attack_confirmed"] is False


def test_missing_host_and_removed_ports_do_not_create_security_finding() -> None:
    result = assess_network_events([
        {"type": "host_not_responding", "ip_address": "192.168.1.40"},
        {"type": "host_ports_changed", "ip_address": "192.168.1.50",
         "added_ports": [], "no_longer_responding_ports": [22]},
    ])
    assert result["count"] == 0


def test_unlisted_new_port_does_not_get_overstated() -> None:
    result = assess_network_events([
        {"type": "host_ports_changed", "ip_address": "192.168.1.60",
         "added_ports": [12345], "no_longer_responding_ports": []}
    ])
    assert result["count"] == 0
