"""Tests for local HMAC evidence integrity seals."""

from app.services.evidence_integrity import seal_evidence_record, verify_evidence_record


def test_seal_and_verify_evidence_with_configured_key(monkeypatch):
    monkeypatch.setenv("NEXUS_EVIDENCE_SIGNING_KEY", "synthetic-test-secret-" + "x" * 32)
    monkeypatch.setenv("NEXUS_EVIDENCE_SIGNING_KEY_ID", "test-key-v1")
    record = {"source": "dns_answer", "signal": "dns_answer_observed", "entity": "192.0.2.10"}
    sealed = seal_evidence_record(record)
    assert sealed["integrity_seal"]["status"] == "sealed"
    assert verify_evidence_record(sealed)["integrity_status"] == "integrity_match"
    assert record.get("integrity_seal") is None


def test_modified_record_fails_verification(monkeypatch):
    monkeypatch.setenv("NEXUS_EVIDENCE_SIGNING_KEY", "synthetic-test-secret-" + "x" * 32)
    sealed = seal_evidence_record({"source": "dns_answer", "severity": "info"})
    sealed["severity"] = "critical"
    result = verify_evidence_record(sealed)
    assert result["integrity_status"] == "integrity_mismatch"
    assert result["integrity_verified"] is False


def test_missing_or_short_key_fails_closed(monkeypatch):
    monkeypatch.delenv("NEXUS_EVIDENCE_SIGNING_KEY", raising=False)
    unsigned = seal_evidence_record({"source": "dns_answer"})
    assert unsigned["integrity_seal"]["status"] == "signing_key_not_configured"
    assert verify_evidence_record(unsigned)["integrity_verified"] is False
    monkeypatch.setenv("NEXUS_EVIDENCE_SIGNING_KEY", "too-short")
    assert seal_evidence_record({"source": "dns_answer"})["integrity_seal"]["status"] == (
        "signing_key_too_short"
    )


def test_key_rotation_and_invalid_key_id_are_detected(monkeypatch):
    monkeypatch.setenv("NEXUS_EVIDENCE_SIGNING_KEY", "synthetic-test-secret-" + "x" * 32)
    monkeypatch.setenv("NEXUS_EVIDENCE_SIGNING_KEY_ID", "key-one")
    sealed = seal_evidence_record({"source": "health_alert"})
    monkeypatch.setenv("NEXUS_EVIDENCE_SIGNING_KEY_ID", "key-two")
    assert verify_evidence_record(sealed)["integrity_status"] == "key_id_mismatch"
    monkeypatch.setenv("NEXUS_EVIDENCE_SIGNING_KEY_ID", "bad\nkey")
    assert verify_evidence_record(sealed)["integrity_status"] == "signing_key_id_invalid"


def test_caller_cannot_modify_seal_without_detection(monkeypatch):
    monkeypatch.setenv("NEXUS_EVIDENCE_SIGNING_KEY", "synthetic-test-secret-" + "x" * 32)
    sealed = seal_evidence_record({"source": "lan_discovery"})
    sealed["integrity_seal"]["signature"] = "0" * 64
    assert verify_evidence_record(sealed)["integrity_status"] == "integrity_mismatch"
