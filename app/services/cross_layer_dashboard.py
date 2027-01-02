"""Privacy-conscious dashboard summary for cross-layer case intelligence."""

from typing import Any

from app.services.cross_layer_case_outcomes import analyse_cross_layer_recommendation_outcomes
from app.services.cross_layer_case_prioritisation import prioritise_cross_layer_cases
from app.services.cross_layer_case_trends import analyse_cross_layer_case_trends


def build_cross_layer_dashboard_summary(limit: int = 100) -> dict[str, Any]:
    """Combine bounded case priorities, recurring patterns, and analyst outcomes."""
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100.")

    priorities = prioritise_cross_layer_cases(limit=limit)
    trends = analyse_cross_layer_case_trends(limit=limit)
    outcomes = analyse_cross_layer_recommendation_outcomes(limit=limit)

    section_availability = {
        "case_priorities": bool(priorities.get("available")),
        "recurring_patterns": bool(trends.get("available")),
        "recommendation_outcomes": bool(outcomes.get("available")),
    }
    available_sections = sum(section_availability.values())
    coverage_status = (
        "complete" if available_sections == 3
        else "partial" if available_sections > 0
        else "unavailable"
    )

    priority_counts = {
        band: sum(
            1 for case in priorities.get("prioritised_cases", [])
            if case.get("priority") == band
        )
        for band in ("critical", "high", "medium", "low")
    }
    status_counts = trends.get("workflow_status_counts", {})
    return {
        "available": any(
            section.get("available")
            for section in (priorities, trends, outcomes)
        ),
        "window": {"case_limit": limit},
        "data_coverage": {
            "status": coverage_status,
            "available_section_count": available_sections,
            "total_section_count": 3,
            "sections": section_availability,
            "meaning": (
                "Complete means all summary sources returned saved data; "
                "partial means only some sources were available; "
                "unavailable means none had saved data."
            ),
        },
        "case_summary": {
            "cases_analysed": priorities.get("cases_analysed", 0),
            "workflow_status_counts": status_counts,
            "priority_counts": priority_counts,
            "highest_priority_cases": [
                {
                    "case_id": item["case_id"],
                    "status": item["status"],
                    "priority": item["priority"],
                    "priority_score": item["priority_score"],
                    "pending_recommendation_count": item[
                        "pending_recommendation_count"
                    ],
                    "issue_still_present_count": item["issue_still_present_count"],
                }
                for item in priorities.get("prioritised_cases", [])[:10]
            ],
        },
        "recurrence_summary": {
            "recurring_pattern_count": trends.get("recurring_pattern_count", 0),
            "recurring_signal_count": trends.get("recurring_signal_count", 0),
            "top_patterns": trends.get("recurring_patterns", [])[:5],
            "top_signals": trends.get("recurring_signals", [])[:5],
        },
        "recommendation_summary": {
            "recommendation_count": outcomes.get("recommendation_count", 0),
            "reviewed_recommendation_count": outcomes.get(
                "reviewed_recommendation_count", 0
            ),
            "pending_review_count": outcomes.get("pending_review_count", 0),
            "latest_outcome_counts": outcomes.get("latest_outcome_counts", {}),
            "categories": outcomes.get("categories", [])[:10],
        },
        "interpretation": {
            "priority_scores": (
                "Deterministic workflow triage heuristics, not risk probabilities."
            ),
            "recurrence": (
                "Repeated source/signal labels are investigation clues, not root-cause proof."
            ),
            "review_outcomes": (
                "Analyst-entered outcomes are not independently verified "
                "and do not prove remediation."
            ),
        },
        "limitations": [
            "The summary uses only the newest bounded set of saved "
            "cross-layer cases.",
            "Coverage describes source availability, not completeness or quality "
            "of the underlying network observations.",
            "No case titles, notes, IP addresses, domains, or evidence "
            "payloads are included.",
            "Priority scores and recurring patterns are descriptive workflow aids, "
            "not attack findings.",
            "Analyst outcomes are not independently verified.",
            "No live checks, probes, external lookups, or infrastructure "
            "changes are performed.",
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
