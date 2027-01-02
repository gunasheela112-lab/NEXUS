"""Evidence-linked, non-executing DNS investigation guidance."""

from typing import Any

from app.services.dns_intelligence_correlation import correlate_dns_intelligence


def build_dns_investigation_recommendations(
    limit: int = 500,
    window_seconds: int = 3600,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Translate observed DNS patterns into manual checks; never execute them."""
    correlation = correlate_dns_intelligence(
        limit=limit,
        window_seconds=window_seconds,
        db_path=db_path,
    )
    components = correlation["components"]
    diagnosis = components["failure_diagnosis"]
    reliability = components["resolver_reliability"]
    profile = components["behaviour_profile"]
    recommendations = []
    seen: set[tuple[str, str]] = set()

    for finding in diagnosis.get("findings", []):
        finding_type = finding["type"]
        if finding_type == "resolver_specific_failure_pattern":
            resolver = finding.get("resolver_ip") or "unspecified"
            key = ("resolver", resolver)
            if key in seen:
                continue
            seen.add(key)
            recommendations.append({
                "id": f"dns-resolver-review-{len(recommendations) + 1}",
                "priority": "high",
                "category": "resolver_configuration_or_path",
                "scope": {"resolver_ip": finding.get("resolver_ip")},
                "reason": finding["interpretation"],
                "evidence": finding["domains_with_alternate_resolver_success"],
                "steps": [
                    "Confirm the resolver address and intended role with the network "
                    "administrator.",
                    "Compare resolver configuration, forwarding targets, and filtering "
                    "policy with a known-good resolver.",
                    "Review resolver service logs for matching SERVFAIL, REFUSED, or "
                    "timeout observations.",
                    "From an authorised test host, compare the same domain queries against "
                    "the approved resolvers.",
                ],
                "expected_observation": (
                    "Determine whether failures follow this resolver, its policy, "
                    "or its upstream path."
                ),
                "requires_authorised_operator": True,
            })
        elif finding_type == "domain_specific_failure_pattern":
            domain = finding["query_name"]
            key = ("domain", domain)
            if key in seen:
                continue
            seen.add(key)
            recommendations.append({
                "id": f"dns-domain-review-{len(recommendations) + 1}",
                "priority": "medium",
                "category": "domain_or_record_validation",
                "scope": {"query_name": domain},
                "reason": finding["interpretation"],
                "evidence": finding["resolvers_with_errors_but_other_domain_success"],
                "steps": [
                    "Verify the queried domain spelling and intended hostname with its owner.",
                    "Check the relevant record and delegation through the organisation's "
                    "approved DNS administration process.",
                    "Compare resolver filtering, split-horizon DNS, and policy differences.",
                    "Repeat a controlled query from an authorised host and record the "
                    "response code.",
                ],
                "expected_observation": (
                    "Determine whether the response is caused by domain data, "
                    "delegation, or resolver policy."
                ),
                "requires_authorised_operator": True,
            })

    for finding in reliability.get("findings", []):
        resolver = finding.get("resolver_ip") or "unspecified"
        key = ("reliability", resolver)
        if key in seen:
            continue
        seen.add(key)
        recommendations.append({
            "id": f"dns-reliability-review-{len(recommendations) + 1}",
            "priority": "high",
            "category": "resolver_reliability_change",
            "scope": {"resolver_ip": finding.get("resolver_ip")},
            "reason": (
                "The resolver error-response rate increased between adjacent "
                "windows with sufficient observations."
            ),
            "evidence": {
                "previous_error_rate_percent": finding["previous_error_rate_percent"],
                "current_error_rate_percent": finding["current_error_rate_percent"],
                "change_percentage_points": finding["change_percentage_points"],
            },
            "steps": [
                "Check resolver service health and resource utilisation for the affected period.",
                "Review resolver and upstream network logs for matching time-correlated errors.",
                "Compare the same period with another approved resolver and unaffected clients.",
                "Check for recent authorised changes to forwarding, filtering, or network paths.",
            ],
            "expected_observation": (
                "Identify whether the change is local to the resolver, upstream, "
                "or limited to a client segment."
            ),
            "requires_authorised_operator": True,
        })

    for item in profile.get("nxdomain_domains", []):
        if item["count"] < 2:
            continue
        domain = item["value"]
        key = ("nxdomain", domain)
        if key in seen:
            continue
        seen.add(key)
        recommendations.append({
            "id": f"dns-negative-answer-review-{len(recommendations) + 1}",
            "priority": "informational",
            "category": "negative_dns_answers",
            "scope": {"query_name": domain},
            "reason": (
                f"{item['count']} NXDOMAIN responses were observed for this name. "
                "NXDOMAIN is a negative answer, not a resolver transport error."
            ),
            "evidence": {"nxdomain_count": item["count"]},
            "steps": [
                "Confirm the hostname is expected to exist and check for spelling errors.",
                "If the name should exist, ask its DNS administrator to verify records "
                "and delegation.",
                "Check whether the observed NXDOMAIN responses are expected for "
                "application discovery or retired names.",
            ],
            "expected_observation": (
                "Establish whether the negative answers are expected or indicate missing DNS data."
            ),
            "requires_authorised_operator": True,
        })

    if not recommendations:
        recommendations.append({
            "id": "dns-observation-review-1",
            "priority": "informational",
            "category": "evidence_collection",
            "scope": {},
            "reason": (
                "The available imported DNS observations do not support a specific "
                "failure investigation path."
            ),
            "evidence": {
                "events_analysed": correlation["events_analysed"],
                "assessment": correlation["assessment"],
            },
            "steps": [
                "Import a representative, time-stamped sample of DNS query metadata "
                "from an authorised source.",
                "Include resolver address, query name, query type, response code, and "
                "observation time where available.",
                "Compare the same query set across relevant approved resolvers.",
            ],
            "expected_observation": (
                "Collect enough comparable evidence to distinguish a resolver, "
                "domain, or transient pattern."
            ),
            "requires_authorised_operator": True,
        })

    return {
        "available": bool(correlation["events_analysed"]),
        "assessment": correlation["assessment"],
        "events_analysed": correlation["events_analysed"],
        "recommendation_count": len(recommendations),
        "recommendations": recommendations,
        "execution_mode": "guidance_only",
        "root_cause_confirmed": False,
        "attack_confirmed": False,
        "limitations": [
            "Recommendations are generated from imported DNS metadata and are not a "
            "confirmed diagnosis.",
            "Steps are guidance only; NEXUS does not execute DNS queries, change "
            "resolver settings, or modify infrastructure.",
            "Resolver policies, caches, filtering, upstream paths, and incomplete "
            "observations can affect the findings.",
            "Perform checks only with appropriate authorisation and organisational procedures.",
        ],
    }
