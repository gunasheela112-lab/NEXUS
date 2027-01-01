"""Tests for passive gateway, DHCP, and ARP integrity analysis."""

import pytest

from app.services.network_integrity import analyse_network_integrity


def arp(ip_address: str, mac_address: str) -> dict[str, str]:
    return {
        "observation_type": "arp_binding",
        "ip_address": ip_address,
        "mac_address": mac_address,
    }


def gateway(gateway_ip: str) -> dict[str, str]:
    return {"observation_type": "gateway", "gateway_ip": gateway_ip}


def test_conflicting_arp_binding_is_flagged():
    result = analyse_network_integrity([
        arp("192.0.2.1", "02:00:00:00:00:01"),
        arp("192.0.2.1", "02:00:00:00:00:02"),
    ])
    assert result["finding_count"] == 1
    assert result["findings"][0]["signal"] == "conflicting_arp_binding"
    assert result["attack_confirmed"] is False


def test_repeated_identical_arp_binding_is_not_flagged():
    observation = arp("192.0.2.1", "02:00:00:00:00:01")
    result = analyse_network_integrity([observation, observation])
    assert result["finding_count"] == 0


def test_dhcp_server_not_in_operator_allowlist_is_reviewed():
    result = analyse_network_integrity(
        [{"observation_type": "dhcp_offer", "server_ip": "192.0.2.5"}],
        trusted_dhcp_servers=["192.0.2.1"],
    )
    assert result["findings"][0]["signal"] == "unrecognised_dhcp_server"


def test_gateway_difference_is_reviewed():
    result = analyse_network_integrity(
        [gateway("192.0.2.254")],
        expected_gateway="192.0.2.1",
    )
    assert result["findings"][0]["signal"] == "unexpected_gateway_observation"


def test_gateway_matching_expected_value_is_not_flagged():
    result = analyse_network_integrity(
        [gateway("192.0.2.1")],
        expected_gateway="192.0.2.1",
    )
    assert result["finding_count"] == 0


def test_additional_gateway_is_flagged_when_expected_is_present():
    result = analyse_network_integrity(
        [gateway("192.0.2.1"), gateway("192.0.2.254")],
        expected_gateway="192.0.2.1",
    )
    assert result["findings"][0]["signal"] == "unexpected_gateway_observation"


def test_invalid_observations_are_rejected():
    with pytest.raises(ValueError):
        analyse_network_integrity([])
    with pytest.raises(ValueError):
        analyse_network_integrity([arp("not-an-ip", "02:00:00:00:00:01")])
    with pytest.raises(ValueError):
        analyse_network_integrity([arp("192.0.2.1", "bad")])
    with pytest.raises(ValueError):
        analyse_network_integrity([{"observation_type": "unknown"}])
