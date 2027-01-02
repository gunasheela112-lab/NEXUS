"""Evidence-explained prioritisation for saved DNS investigation cases."""

import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any

from app.services.dns_case_trends import IGNORED_DIAGNOSES, _case_signatures
from app.services.dns_investigation_cases import _path, list_dns_investigation_cases

COMPLETED_OUTCOMES = {"issue_resolved", "no_issue_found"}


def _evidence_strength(evidence: dict[str, Any]) -> tuple[int, list[str]]:
    """Score the breadth of saved evidence without treating volume as certainty."""
    score = 0
    reasons = []
    event_count = evidence.get("events_analysed", 0)
    if event_count >= 20:
        score += 15
        reasons.append(
            "At least 20 DNS observations were captured (+15 evidence points)."
        )
    elif event_count >= 5:
        score += 10
        reasons.append(
            "At least 5 DNS observations were captured (+10 evidence points)."
        )
    elif event_count > 0:
        score += 5
        reasons.append(
            "DNS observations are present, but the sample is small (+5 evidence points)."
        )

    components = evidence.get("components", {})
    diagnosis = components.get("failure_diagnosis", {})
    diagnosis_findings = diagnosis.get("findings", [])
    reliability_findings = components.get("resolver_reliability", {}).get("findings", [])
    corroborated = evidence.get("corroborated_findings", [])
    if diagnosis_findings:
        score += 5
        reasons.append("Failure-diagnosis findings are present (+5 evidence points).")
    if reliability_findings:
        score += 5
        reasons.append("Resolver-reliability findings are present (+5 evidence points).")
    if corroborated:
        score += 10
        reasons.append("Cross-component corroboration is present (+10 evidence points).")
    if diagnosis.get("diagnosis") in IGNORED_DIAGNOSES:
        score = min(score, 10)
        reasons.append(
            "The diagnosis is inconclusive or reports no failure pattern; "
            "evidence score is capped."
        )
    return min(score, 35), reasons


def prioritise_dns_investigation_cases(
    limit: int = 100,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Rank saved DNS cases using transparent workflow and evidence heuristics."""
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100.")

    cases = list_dns_investigation_cases(db_path)["cases"][:limit]
    if not cases:
        return {
            "available": False,
            "cases_analysed": 0,
            "prioritised_cases": [],
            "method": "No saved DNS cases are available to prioritise.",
            "root_cause_confirmed": False,
            "attack_confirmed": False,
        }

    path = _path(db_path)
    reviews_by_case: dict[int, dict[str, str]] = defaultdict(dict)
    if path.exists():
        case_ids = [case["id"] for case in cases]
        placeholders = ",".join("?" for _ in case_ids)
        with sqlite3.connect(path) as connection:
            rows = connection.execute(
                f"""SELECT case_id, recommendation_id, outcome
                FROM dns_case_recommendation_reviews
                WHERE case_id IN ({placeholders}) ORDER BY id""",
                case_ids,
            ).fetchall()
        for case_id, recommendation_id, outcome in rows:
            reviews_by_case[case_id][recommendation_id] = outcome

    signature_cases: dict[str, set[int]] = defaultdict(set)
    signatures_by_case = {}
    for case in cases:
        signatures, _ = _case_signatures(case)
        signatures_by_case[case["id"]] = signatures
        for signature in signatures:
            signature_cases[signature].add(case["id"])

    results = []
    for case in cases:
        case_id = case["id"]
        recommendations = case.get("recommendations", {}).get("recommendations", [])
        latest = reviews_by_case.get(case_id, {})
        pending = []
        still_present = 0
        for recommendation in recommendations:
            recommendation_id = recommendation.get("id")
            outcome = latest.get(recommendation_id)
            if outcome not in COMPLETED_OUTCOMES:
                pending.append(recommendation_id)
            if outcome == "issue_still_present":
                still_present += 1

        evidence_score, reasons = _evidence_strength(case.get("evidence", {}))
        score = evidence_score
        factors = [{"factor": "evidence_strength", "points": evidence_score}]
        unresolved_points = min(len(pending) * 4, 20)
        if unresolved_points:
            score += unresolved_points
            factors.append({"factor": "unresolved_recommendations", "points": unresolved_points})
            reasons.append(
                f"{len(pending)} recommendation(s) do not have a completed "
                f"review (+{unresolved_points})."
            )
        persistent_points = min(still_present * 8, 24)
        if persistent_points:
            score += persistent_points
            factors.append({"factor": "issue_still_present", "points": persistent_points})
            reasons.append(
                f"{still_present} recommendation(s) were last recorded as "
                f"still present (+{persistent_points})."
            )

        recurring_signatures = [
            signature for signature in signatures_by_case[case_id]
            if len(signature_cases[signature]) >= 2
        ]
        recurrence_points = 10 if recurring_signatures else 0
        if recurrence_points:
            score += recurrence_points
            factors.append({"factor": "recurrence", "points": recurrence_points})
            reasons.append(
                "At least one diagnosis or finding label appears in another saved case (+10)."
            )

        status_points = {"open": 15, "acknowledged": 8, "resolved": 0}.get(case["status"], 0)
        if status_points:
            score += status_points
            factors.append({"factor": "workflow_status", "points": status_points})
            reasons.append(f"The case is {case['status']} (+{status_points}).")

        priority = (
            "critical" if score >= 65 else
            "high" if score >= 45 else
            "medium" if score >= 25 else
            "low"
        )
        results.append({
            "case_id": case_id,
            "status": case["status"],
            "created_at": case["created_at"],
            "priority": priority,
            "priority_score": score,
            "evidence_strength_score": evidence_score,
            "recommendation_count": len(recommendations),
            "pending_recommendation_count": len(pending),
            "issue_still_present_count": still_present,
            "recurring_pattern_count": len(recurring_signatures),
            "factors": factors,
            "reasons": reasons,
        })

    results.sort(key=lambda item: (-item["priority_score"], item["created_at"], item["case_id"]))
    return {
        "available": True,
        "cases_analysed": len(cases),
        "prioritised_case_count": len(results),
        "prioritised_cases": results,
        "method": (
            "Deterministic heuristic: evidence breadth (maximum 35), unresolved "
            "recommendations (maximum 20), still-present outcomes (maximum 24), "
            "recurrence (10), and workflow status (maximum 15). Scores rank review "
            "urgency; they are not probabilities or proof of impact, root cause, "
            "compromise, or attack."
        ),
        "priority_bands": {
            "critical": "65 or more",
            "high": "45 to 64",
            "medium": "25 to 44",
            "low": "below 25",
        },
        "limitations": [
            (
                "Evidence strength reflects the presence and volume of saved evidence, "
                "not its independent validity."
            ),
            "Recommendation outcomes are analyst-entered and are not independently verified.",
            "Recurring labels may come from overlapping observations or a shared dataset.",
            "Priority scores are workflow aids, not calibrated risk or attack probabilities.",
            (
                "The response omits resolver addresses, queried domains, case titles, "
                "and analyst notes."
            ),
            (
                "No live DNS traffic is processed, no probes are executed, "
                "and no infrastructure is changed."
            ),
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
