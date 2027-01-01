"""Tests for NEXUS cross-source evidence correlation."""

from app.services.correlation import correlate_evidence


def test_correlates_same_ip_from_distinct_sources():
    result = correlate_evidence(
        [
            {
                "entity": "2001:0db8:0000:0000:0000:0000:0000:0010",
                "source": "lan_discovery",
                "severity": "info",
                "message": "Host responded.",
            },
            {
                "entity": "2001:db8::10",
                "source": "health_alert",
                "severity": "critical",
                "message": "Connectivity issue observed.",
            },
        ]
    )

    assert result["count"] == 1
    assert result["correlations"][0]["sources"] == ["health_alert", "lan_discovery"]
    assert result["correlations"][0]["attack_confirmed"] is False
    assert result["correlations"][0]["severity"] == "critical"


def test_does_not_correlate_duplicate_source_only():
    result = correlate_evidence(
        [
            {"entity": "192.168.1.10", "source": "lan_discovery"},
            {"entity": "192.168.1.10", "source": "lan_discovery"},
        ]
    )

    assert result["count"] == 0
    assert result["uncorrelated_count"] == 2


def test_does_not_merge_different_entities_or_fuzzy_names():
    result = correlate_evidence(
        [
            {"entity": "192.168.1.10", "source": "lan_discovery"},
            {"entity": "192.168.1.11", "source": "health_alert"},
            {"entity": "Gateway", "source": "network_change"},
            {"entity": "Gateway-1", "source": "health_alert"},
        ]
    )

    assert result["count"] == 0


def test_normalises_ip_and_case_for_exact_identifier_matching():
    result = correlate_evidence(
        [
            {"entity": "GATEWAY", "source": "network_change"},
            {"entity": "gateway", "source": "health_alert"},
        ]
    )

    assert result["count"] == 1
    assert result["correlations"][0]["entity"] == "gateway"


def test_ignores_observations_without_entity_or_source():
    result = correlate_evidence(
        [
            {"entity": None, "source": "health_alert"},
            {"entity": "192.168.1.10"},
        ]
    )

    assert result["count"] == 0
    assert result["evidence_count"] == 0
