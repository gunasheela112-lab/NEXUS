"""Tests for local collector source identity configuration."""

from app.services.collector_source_identity import configured_collector_source_id


def test_reads_explicit_local_collector_identity(monkeypatch):
    monkeypatch.setenv("NEXUS_SOURCE_ID_DNS_ANSWER", "lab-dns-resolver")
    assert configured_collector_source_id("dns_answer") == "lab-dns-resolver"


def test_missing_or_blank_identity_fails_closed(monkeypatch):
    monkeypatch.delenv("NEXUS_SOURCE_ID_DNS_ANSWER", raising=False)
    assert configured_collector_source_id("dns_answer") is None
    monkeypatch.setenv("NEXUS_SOURCE_ID_DNS_ANSWER", "   ")
    assert configured_collector_source_id("dns_answer") is None


def test_untrusted_or_unknown_categories_are_never_mapped(monkeypatch):
    monkeypatch.setenv("NEXUS_SOURCE_ID_SECURITY_EVENT", "caller-event")
    assert configured_collector_source_id("security_event") is None
    assert configured_collector_source_id("unknown") is None


def test_rejects_overlong_and_control_character_values(monkeypatch):
    monkeypatch.setenv("NEXUS_SOURCE_ID_DNS_ANSWER", "x" * 121)
    assert configured_collector_source_id("dns_answer") is None
    monkeypatch.setenv("NEXUS_SOURCE_ID_DNS_ANSWER", "lab\nresolver")
    assert configured_collector_source_id("dns_answer") is None
