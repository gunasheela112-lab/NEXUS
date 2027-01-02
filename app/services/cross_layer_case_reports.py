"""Consolidated reporting for saved cross-layer investigation cases."""

# ruff: noqa: I001
from datetime import UTC, datetime
from typing import Any

from app.services.cross_layer_cases import (
    get_cross_layer_case_activity,
    get_cross_layer_case_report,
)
from app.services.cross_layer_recommendation_reviews import (
    get_cross_layer_recommendation_reviews,
)
from app.services.cross_layer_recommendations import build_cross_layer_recommendations


COMPLETED_REVIEW_OUTCOMES = {"issue_resolved", "no_issue_found"}


def build_cross_layer_case_report(
    case_id: int,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Combine the saved evidence, guidance, analyst reviews, and case timeline."""
    saved = get_cross_layer_case_report(case_id, db_path)
    recommendations_data = build_cross_layer_recommendations(saved["snapshot"])
    review_data = get_cross_layer_recommendation_reviews(case_id, db_path)
    activity_data = get_cross_layer_case_activity(case_id, db_path)

    reviews = review_data["reviews"]
    latest_by_recommendation = {}
    review_counts = {}
    outcome_counts = {}
    for review in reviews:
        recommendation_id = review["recommendation_id"]
        latest_by_recommendation[recommendation_id] = review
        review_counts[recommendation_id] = review_counts.get(recommendation_id, 0) + 1
        outcome = review["outcome"]
        outcome_counts[outcome] = outcome_counts.get(outcome, 0) + 1

    recommendation_results = []
    for recommendation in recommendations_data.get("recommendations", []):
        recommendation_id = recommendation["id"]
        latest = latest_by_recommendation.get(recommendation_id)
        verified = bool(latest and latest["outcome"] in COMPLETED_REVIEW_OUTCOMES)
        recommendation_results.append(
            {
                "recommendation": recommendation,
                "latest_review": latest,
                "review_count": review_counts.get(recommendation_id, 0),
                "verification_status": (
                    "verified_complete" if verified else "pending_or_inconclusive"
                ),
            }
        )

    verified_count = sum(
        item["verification_status"] == "verified_complete"
        for item in recommendation_results
    )
    return {
        "available": True,
        "report_type": "cross_layer_investigation_case",
        "generated_at": datetime.now(UTC).isoformat(),
        "case": saved["case"],
        "evidence_snapshot": saved["snapshot"],
        "recommendation_summary": {
            "total": len(recommendation_results),
            "verified_complete": verified_count,
            "pending_or_inconclusive": len(recommendation_results) - verified_count,
            "items": recommendation_results,
        },
        "review_summary": {
            "total_reviews": len(reviews),
            "outcome_counts": outcome_counts,
            "reviews": reviews,
        },
        "activity_timeline": activity_data["activities"],
        "limitations": [
            "The report uses the point-in-time evidence snapshot saved when the case was created.",
            "Recommendations are regenerated from that saved snapshot; "
            "they do not refresh live observations.",
            "Review outcomes and after-check evidence are supplied by an analyst "
            "and are not independently verified.",
            "Verified-complete means the latest recorded outcome is issue_resolved "
            "or no_issue_found; it is not proof of remediation.",
            "A resolved case status is an analyst workflow decision, "
            "not proof that the underlying issue is fixed.",
            "The report does not execute checks, contact external services, "
            "or change infrastructure.",
            "IP correlation is an investigation lead, not proof of common cause or compromise.",
            "Saved evidence may contain real local network identifiers; keep the database private.",
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
