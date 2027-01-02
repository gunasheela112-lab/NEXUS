"""Evidence-based DNS failure classification from imported query metadata."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any

from app.services.dns_intelligence import get_dns_query_history

ERROR_CODES = {"SERVFAIL", "REFUSED", "TIMEOUT"}


def _outcome(events: list[dict[str, Any]]) -> str:
    codes = Counter(event["response_code"] for event in events)
    total = len(events)
    if total < 2:
        return "insufficient_samples"
    if codes["NXDOMAIN"] / total >= 0.5:
        return "negative_answer"
    if sum(codes[code] for code in ERROR_CODES) / total >= 0.5:
        return "resolver_error"
    if codes["NOERROR"] / total >= 0.5:
        return "successful"
    return "mixed_responses"


def diagnose_dns_failures(
    limit: int = 500,
    window_seconds: int = 3600,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Classify observed DNS failure patterns without active probes or external lookups."""
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500.")
    if not 60 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be between 60 and 86400.")

    history = get_dns_query_history(limit=limit, db_path=db_path)
    if not history["events"]:
        return {
            "events_analysed": 0,
            "window_seconds": window_seconds,
            "anchor_timestamp": None,
            "diagnosis": "insufficient_evidence",
            "resolver_summaries": [],
            "domain_summaries": [],
            "findings": [],
            "finding_count": 0,
            "limitations": [
                "No imported DNS query metadata is available.",
                "No active DNS probes or external lookups are performed.",
            ],
        }

    parsed = [
        (event, datetime.fromisoformat(event["queried_at"].replace("Z", "+00:00")))
        for event in history["events"]
    ]
    anchor = max(timestamp for _, timestamp in parsed)
    start = anchor - timedelta(seconds=window_seconds)
    recent = [
        event for event, timestamp in parsed
        if start < timestamp <= anchor
    ]
    by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    by_resolver: dict[str, set[str]] = defaultdict(set)
    by_domain: dict[str, set[str]] = defaultdict(set)
    for event in recent:
        resolver = event.get("resolver_ip") or "unspecified"
        domain = event["query_name"]
        by_pair[(resolver, domain)].append(event)
        by_resolver[resolver].add(domain)
        by_domain[domain].add(resolver)

    pair_outcomes = {
        pair: _outcome(events) for pair, events in by_pair.items()
    }
    resolver_summaries = []
    for resolver in sorted(by_resolver):
        outcomes = [
            pair_outcomes[(resolver, domain)]
            for domain in sorted(by_resolver[resolver])
        ]
        resolver_summaries.append({
            "resolver_ip": None if resolver == "unspecified" else resolver,
            "domains_observed": len(outcomes),
            "resolver_error_domains": outcomes.count("resolver_error"),
            "successful_domains": outcomes.count("successful"),
            "negative_answer_domains": outcomes.count("negative_answer"),
        })

    domain_summaries = []
    for domain in sorted(by_domain):
        outcomes = [
            pair_outcomes[(resolver, domain)]
            for resolver in sorted(by_domain[domain])
        ]
        domain_summaries.append({
            "query_name": domain,
            "resolvers_observed": len(outcomes),
            "resolver_error_resolvers": outcomes.count("resolver_error"),
            "successful_resolvers": outcomes.count("successful"),
            "negative_answer_resolvers": outcomes.count("negative_answer"),
        })

    findings = []
    resolver_candidates = []
    for resolver in sorted(by_resolver):
        failed_domains = [
            domain for domain in by_resolver[resolver]
            if pair_outcomes[(resolver, domain)] == "resolver_error"
        ]
        corroborated = [
            domain for domain in failed_domains
            if any(
                other != resolver
                and pair_outcomes.get((other, domain)) == "successful"
                for other in by_domain[domain]
            )
        ]
        if len(corroborated) >= 2:
            resolver_candidates.append(resolver)
            findings.append({
                "type": "resolver_specific_failure_pattern",
                "resolver_ip": None if resolver == "unspecified" else resolver,
                "domains_with_alternate_resolver_success": sorted(corroborated),
                "interpretation": (
                    "This resolver returned predominantly error responses for multiple "
                    "domains while another observed resolver succeeded for those domains."
                ),
                "review_required": True,
                "root_cause_confirmed": False,
            })

    domain_candidates = []
    for domain in sorted(by_domain):
        failed_resolvers = [
            resolver for resolver in by_domain[domain]
            if pair_outcomes[(resolver, domain)] == "resolver_error"
        ]
        corroborated = [
            resolver for resolver in failed_resolvers
            if any(
                other_domain != domain
                and pair_outcomes.get((resolver, other_domain)) == "successful"
                for other_domain in by_resolver[resolver]
            )
        ]
        if len(corroborated) >= 2:
            domain_candidates.append(domain)
            findings.append({
                "type": "domain_specific_failure_pattern",
                "query_name": domain,
                "resolvers_with_errors_but_other_domain_success": sorted(corroborated),
                "interpretation": (
                    "Multiple observed resolvers returned predominantly error responses "
                    "for this domain while each succeeded for at least one other domain."
                ),
                "review_required": True,
                "root_cause_confirmed": False,
            })

    if resolver_candidates and domain_candidates:
        diagnosis = "mixed_or_overlapping_patterns"
    elif resolver_candidates:
        diagnosis = "likely_resolver_specific"
    elif domain_candidates:
        diagnosis = "likely_domain_specific"
    elif any(value == "negative_answer" for value in pair_outcomes.values()):
        diagnosis = "negative_dns_answers_observed"
    elif recent and all(value == "successful" for value in pair_outcomes.values()):
        diagnosis = "no_failure_pattern_observed"
    else:
        diagnosis = "insufficient_or_inconclusive_evidence"

    return {
        "events_analysed": len(recent),
        "window_seconds": window_seconds,
        "anchor_timestamp": anchor.isoformat(),
        "diagnosis": diagnosis,
        "resolver_summaries": resolver_summaries,
        "domain_summaries": domain_summaries,
        "findings": findings,
        "finding_count": len(findings),
        "method": (
            "Per-resolver/domain response-code majorities within a bounded window, "
            "cross-checked against other observed resolvers and domains."
        ),
        "limitations": [
            "Only explicitly imported DNS metadata is analysed; "
            "missing observations can change the interpretation.",
            "At least two events per resolver/domain pair are required to classify its outcome.",
            "A negative NXDOMAIN answer is distinct from a resolver transport or service error.",
            "Different resolvers may use different policies, caches, filters, or upstream paths.",
            "Observed patterns suggest where to investigate; they do not establish "
            "root cause, domain validity, or malicious activity.",
            "No active DNS probes, packet payload capture, external lookups, "
            "or network configuration changes occur.",
        ],
        "root_cause_confirmed": False,
    }
