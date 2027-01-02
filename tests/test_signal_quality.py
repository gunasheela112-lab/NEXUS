"""Tests for signal quality grouping and duplicate reduction."""

from app.services.signal_quality import build_signal_quality_report


def test_groups_duplicate_signals_and_preserves_unique_evidence():
    anomalies = [
        {
            "entity": "192.0.2.10",
            "category": "new_tcp_port_response",
            "source": "discovery",
            "severity": "review",
            "evidence": ["TCP port 22 responded."],
            "recommended_review": "Check the service owner.",
        },
        {
            "entity": "192.0.2.10",
            "category": "new_tcp_port_response",
            "source": "discovery",
            "severity": "review",
            "evidence": ["TCP port 22 responded.", "TCP port 445 responded."],
            "recommended_review": "Check the service owner.",
        },
    ]

    result = build_signal_quality_report(anomalies)

    assert result["input_observation_count"] == 2
    assert result["unique_signal_count"] == 1
    assert result["duplicate_observation_count"] == 1
    signal = result["signals"][0]
    assert signal["pattern"] == "repeated_observation"
    assert signal["observation_count"] == 2
    assert signal["evidence"] == [
        "TCP port 22 responded.",
        "TCP port 445 responded.",
    ]
    assert signal["severity"] == "review"


def test_does_not_merge_different_entities_or_sources():
    anomalies = [
        {"entity": "192.0.2.10", "category": "new_host", "source": "discovery"},
        {"entity": "192.0.2.11", "category": "new_host", "source": "discovery"},
        {"entity": "192.0.2.10", "category": "new_host", "source": "inventory"},
    ]

    result = build_signal_quality_report(anomalies)

    assert result["unique_signal_count"] == 3
    assert result["duplicate_observation_count"] == 0


def test_empty_input_returns_available_false():
    result = build_signal_quality_report([])

    assert result["available"] is False
    assert result["signals"] == []
    assert result["repeated_signal_count"] == 0


def test_repetition_does_not_escalate_severity():
    anomalies = [
        {
            "entity": "synthetic-host",
            "category": "health_baseline_deviation",
            "source": "health",
            "severity": "warning",
            "evidence": ["Latency changed."],
        }
    ] * 4

    result = build_signal_quality_report(anomalies)

    assert result["signals"][0]["severity"] == "warning"
    assert result["signals"][0]["observation_count"] == 4
