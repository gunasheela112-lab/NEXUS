"""Combine DNS profiling, reliability, and diagnosis into one evidence view."""

from typing import Any

from app.services.dns_diagnosis import diagnose_dns_failures
from app.services.dns_profile import profile_dns_query_behaviour
from app.services.dns_reliability import analyse_dns_resolver_reliability


def correlate_dns_intelligence(
    limit: int = 500,
    window_seconds: int = 3600,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Correlate independent DNS summaries without asserting attack or root cause."""
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500.")
    if not 60 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be between 60 and 86400.")

    profile = profile_dns_query_behaviour(
        limit=limit,
        window_seconds=window_seconds,
        db_path=db_path,
    )
    diagnosis = diagnose_dns_failures(
        limit=limit,
        window_seconds=window_seconds,
        db_path=db_path,
    )
    reliability = analyse_dns_resolver_reliability(
        limit=limit,
        window_seconds=window_seconds,
        db_path=db_path,
    )

    reliability_alerts = {
        item["resolver_ip"]: item
        for item in reliability.get("findings", [])
        if item.get("signal") == "dns_resolver_error_rate_increased"
    }
    diagnosis_resolvers = {
        item["resolver_ip"]: item
        for item in diagnosis.get("findings", [])
        if item.get("type") == "resolver_specific_failure_pattern"
    }
    profile_resolvers = {
        item["resolver_ip"]: item
        for item in profile.get("resolver_activity", [])
        if item.get("resolver_ip") is not None
    }

    corroborated = []
    for resolver in sorted(set(reliability_alerts) & set(diagnosis_resolvers)):
        activity = profile_resolvers.get(resolver)
        corroborated.append({
            "type": "resolver_issue_corroborated_across_dns_analyses",
            "resolver_ip": resolver,
            "evidence": [
                "Resolver error rate increased between adjacent comparable windows.",
                "The same resolver showed errors across multiple domains while "
                "another observed resolver succeeded for those domains.",
                (
                    f"The behaviour profile recorded {activity['error_rate_percent']}% "
                    "resolver-error responses for this resolver."
                    if activity
                    else "No resolver activity profile was available for this resolver."
                ),
            ],
            "review_required": True,
            "confidence": "corroborated_pattern",
            "root_cause_confirmed": False,
            "attack_confirmed": False,
        })

    if not profile["events_analysed"]:
        assessment = "insufficient_evidence"
    elif corroborated:
        assessment = "multiple_dns_signals_support_resolver_review"
    elif diagnosis["diagnosis"] in {
        "likely_resolver_specific",
        "likely_domain_specific",
        "mixed_or_overlapping_patterns",
    } or reliability.get("finding_count", 0):
        assessment = "dns_pattern_requires_review"
    elif diagnosis["diagnosis"] == "no_failure_pattern_observed":
        assessment = "no_failure_pattern_observed_in_imported_data"
    else:
        assessment = "inconclusive_dns_observations"

    return {
        "events_analysed": profile["events_analysed"],
        "window_seconds": window_seconds,
        "assessment": assessment,
        "corroborated_findings": corroborated,
        "corroborated_finding_count": len(corroborated),
        "components": {
            "behaviour_profile": profile,
            "failure_diagnosis": diagnosis,
            "resolver_reliability": reliability,
        },
        "method": (
            "Combines independently computed query distributions, cross-resolver/"
            "domain failure comparisons, and adjacent-window resolver reliability. "
            "A corroborated finding requires both a resolver-specific diagnosis and "
            "a reliability increase for the same resolver."
        ),
        "limitations": [
            "All conclusions depend on the completeness and accuracy of imported DNS metadata.",
            "The component analyses use different comparison rules and may have "
            "different sample sufficiency.",
            "Different resolver policies, caches, filters, and upstream paths can "
            "explain observed differences.",
            "A corroborated pattern prioritises investigation but does not establish "
            "root cause, compromise, or malicious activity.",
            "NXDOMAIN remains a negative answer and is not treated as a resolver transport error.",
            "No active DNS probes, external lookups, packet payload capture, "
            "or configuration changes occur.",
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
