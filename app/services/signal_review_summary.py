"""Summarise analyst review dispositions without treating them as ground truth."""

from collections import Counter
from typing import Any

from app.services.signal_reviews import get_signal_review_history


def build_signal_review_summary(
    limit: int = 500,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Count recorded review labels and group them by signal category."""
    history = get_signal_review_history(limit=limit, db_path=db_path)
    reviews = history["reviews"]
    overall = Counter(item["disposition"] for item in reviews)
    by_category: dict[str, Counter[str]] = {}
    for item in reviews:
        by_category.setdefault(item["category"], Counter())[item["disposition"]] += 1

    category_summary = [
        {
            "category": category,
            "review_count": sum(counts.values()),
            "dispositions": dict(sorted(counts.items())),
        }
        for category, counts in sorted(by_category.items())
    ]
    return {
        "review_count": len(reviews),
        "unique_signal_count": len(history["latest_by_signal"]),
        "disposition_counts": dict(sorted(overall.items())),
        "category_summary": category_summary,
        "most_recent_review": reviews[0]["reviewed_at"] if reviews else None,
        "method": (
            "Counts analyst-entered dispositions from the most recent bounded review history. "
            "Counts are descriptive and are not model accuracy or false-positive rates."
        ),
        "limitations": [
            "Reviews may be incomplete, subjective, or inconsistent between analysts.",
            "Repeated reviews of one signal are counted as separate review records.",
            (
                "No precision, recall, false-positive rate, or detection accuracy can be "
                "calculated without independently labelled ground truth and a defined "
                "evaluation set."
            ),
        ],
    }
