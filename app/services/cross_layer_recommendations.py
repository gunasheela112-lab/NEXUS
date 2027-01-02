"""Evidence-linked, non-executing cross-layer investigation recommendations."""

# ruff: noqa: I001

from typing import Any


PRIORITY_BY_SEVERITY = {
    "critical": "high",
    "high": "high",
    "warning": "medium",
    "review": "medium",
    "info": "informational",
}


def build_cross_layer_recommendations(
    investigation: dict[str, Any],
) -> dict[str, Any]:
    """Translate correlated evidence into prioritised manual verification guidance."""
    correlations = investigation.get("correlations", [])
    recommendations = []
    for correlation in correlations:
        sources = set(correlation.get("sources", []))
        steps = [
            "Confirm the entity identifier and observation timestamps against an approved "
            "inventory or source system.",
            "Ask the responsible network or security operator whether the combined "
            "activity is expected for this asset and time window.",
        ]
        checks = []
        if "dns_answer" in sources:
            checks.append("dns")
            steps.extend([
                "Compare the observed DNS answer with the organisation's approved DNS "
                "records and resolver logs.",
                "Check whether the hostname, address, and observation time are consistent "
                "with expected service changes or shared hosting.",
            ])
        if "lan_discovery" in sources or "service_exposure" in sources:
            checks.append("network_exposure")
            steps.extend([
                "Compare the discovery change and responding service ports with the "
                "authorised asset inventory and approved service baseline.",
                "Ask the asset owner to verify whether the service or device change was "
                "planned; do not infer a vulnerability from a responding port alone.",
            ])
        if "health_alert" in sources:
            checks.append("availability")
            steps.extend([
                "Review health-check history and monitoring timestamps for the affected "
                "target, including nearby recovery events.",
                "Compare results from an approved monitoring point to distinguish a "
                "target issue from a local path or monitoring limitation.",
            ])
        if "security_event" in sources:
            checks.append("security_events")
            steps.extend([
                "Validate the supplied security-event records against the authoritative "
                "authentication or security log source.",
                "Review event frequency, outcome, time range, and source/target roles; "
                "confirm whether the activity matches an approved test or service.",
            ])
        steps.append(
            "Record the operator's findings and any supporting after-check evidence in "
            "the case activity timeline."
        )
        severity = correlation.get("severity", "info")
        recommendations.append({
            "id": f"cross-layer-review-{len(recommendations) + 1}",
            "entity": correlation.get("entity"),
            "priority": PRIORITY_BY_SEVERITY.get(severity, "informational"),
            "category": "cross_layer_evidence_review",
            "evidence_sources": sorted(sources),
            "evidence_count": correlation.get("evidence_count", 0),
            "reason": (
                f"Observations from {len(sources)} distinct sources reference the same "
                "entity. This warrants contextual review, not an attack conclusion."
            ),
            "checks": checks,
            "steps": steps,
            "expected_observation": (
                "Determine whether the observations are consistent with approved asset "
                "behaviour, a known operational change, a monitoring issue, or an "
                "unresolved discrepancy requiring further authorised investigation."
            ),
            "requires_authorised_operator": True,
            "execution_mode": "guidance_only",
        })

    if not recommendations and investigation.get("available"):
        recommendations.append({
            "id": "cross-layer-evidence-review-1",
            "entity": None,
            "priority": "informational",
            "category": "evidence_quality_review",
            "evidence_sources": sorted(investigation.get("source_counts", {})),
            "evidence_count": investigation.get("evidence_count", 0),
            "reason": (
                "Evidence is available, but no entity is currently referenced by two "
                "distinct observation sources."
            ),
            "checks": ["source_coverage", "time_alignment"],
            "steps": [
                "Check whether the available sources cover the same observation period.",
                "Confirm that authorised discovery comparisons and relevant monitoring "
                "history have been collected.",
                "Import additional approved security-event metadata if it is relevant "
                "to the investigation.",
                "Avoid treating missing or uncorrelated evidence as proof of normality.",
            ],
            "expected_observation": (
                "Establish whether additional independent observations are needed before "
                "drawing an operational conclusion."
            ),
            "requires_authorised_operator": True,
            "execution_mode": "guidance_only",
        })

    return {
        "available": bool(recommendations),
        "investigation_available": bool(investigation.get("available")),
        "recommendation_count": len(recommendations),
        "recommendations": recommendations,
        "assessment": (
            "correlated_evidence_requires_review"
            if investigation.get("correlation_count", 0)
            else "evidence_coverage_review"
            if investigation.get("available")
            else "insufficient_evidence"
        ),
        "execution_mode": "guidance_only",
        "root_cause_confirmed": False,
        "attack_confirmed": False,
        "limitations": [
            "Recommendations are deterministic guidance generated from supplied evidence; "
            "they are not a diagnosis or proof of malicious activity.",
            "IP matches can be ambiguous because of NAT, proxies, CDNs, shared hosting, "
            "and address reuse.",
            "A responding port does not establish service identity, vulnerability, or compromise.",
            "Only authorised operators should perform the suggested checks.",
            "NEXUS does not execute the steps, launch probes, inspect payloads, block traffic, "
            "or change network configuration.",
        ],
    }
