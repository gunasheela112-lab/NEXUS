"""Conservative source-verification policy for cross-layer evidence."""

from collections import Counter
from typing import Any

SOURCE_CLASSES = {
    "dns_answer": "application_record",
    "lan_discovery": "application_record",
    "service_exposure": "derived_record",
    "health_alert": "application_record",
    "security_event": "caller_supplied",
}


def assess_evidence_source(source: object) -> dict[str, Any]:
    """Classify source handling without treating a category label as authentication."""
    if not isinstance(source, str) or source not in SOURCE_CLASSES:
        return {
            "source_class": "unknown",
            "verification_status": "unsupported_source",
            "trusted_source": False,
            "identity_verified": False,
            "integrity_verified": False,
            "verification_method": "none",
            "reason": "No verification policy is defined for this source category.",
        }

    source_class = SOURCE_CLASSES[source]
    return {
        "source_class": source_class,
        "verification_status": "not_verified",
        "trusted_source": False,
        "identity_verified": False,
        "integrity_verified": False,
        "verification_method": "none",
        "reason": (
            "The source category describes how NEXUS handled this evidence; "
            "it does not authenticate the originating system or record."
        ),
    }


def assess_evidence_source_verification(
    evidence: list[dict[str, Any]],
) -> dict[str, Any]:
    """Summarise source verification states without exposing evidence entities."""
    counts: Counter[tuple[str, str]] = Counter()
    for item in evidence:
        assessment = assess_evidence_source(item.get("source"))
        counts[(assessment["source_class"], assessment["verification_status"])] += 1

    sources = [
        {
            "source_class": source_class,
            "verification_status": status,
            "evidence_count": count,
            "trusted_source": False,
        }
        for (source_class, status), count in sorted(counts.items())
    ]
    return {
        "available": bool(evidence),
        "evidence_items_assessed": len(evidence),
        "verified_evidence_items": 0,
        "unverified_evidence_items": sum(
            count for (_, status), count in counts.items() if status != "verified"
        ),
        "trusted_source_categories": [],
        "sources": sources,
        "policy": (
            "Source categories are descriptive, not identities. Verification requires "
            "independent identity and record-integrity checks; none are currently configured."
        ),
        "attack_confirmed": False,
    }
