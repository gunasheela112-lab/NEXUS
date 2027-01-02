"""Descriptive analyst outcome intelligence for cross-layer recommendations."""

import json
import os
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from app.services.cross_layer_recommendations import build_cross_layer_recommendations


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def analyse_cross_layer_recommendation_outcomes(
    limit: int = 100,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Summarise latest analyst outcomes by recommendation category and priority."""
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100.")

    path = _database_path(db_path)
    if not path.exists():
        return _empty_result(limit)

    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cross_layer_cases'"
        ).fetchone()
        if table is None:
            return _empty_result(limit)
        cases = connection.execute(
            """SELECT id, snapshot_json FROM cross_layer_cases
            ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        review_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'cross_layer_recommendation_reviews'"
        ).fetchone()
        review_rows = []
        if review_table and cases:
            case_ids = [case["id"] for case in cases]
            placeholders = ",".join("?" for _ in case_ids)
            review_rows = connection.execute(
                f"""SELECT id, case_id, recommendation_id, outcome
                FROM cross_layer_recommendation_reviews
                WHERE case_id IN ({placeholders}) ORDER BY id""",
                case_ids,
            ).fetchall()

    if not cases:
        return _empty_result(limit)

    latest_reviews: dict[tuple[int, str], str] = {}
    attempts_by_recommendation: dict[tuple[int, str], Counter] = defaultdict(Counter)
    for review in review_rows:
        key = (review["case_id"], review["recommendation_id"])
        latest_reviews[key] = review["outcome"]
        attempts_by_recommendation[key][review["outcome"]] += 1

    category_data: dict[tuple[str, str], dict[str, Any]] = {}
    recommendation_count = 0
    reviewed_count = 0
    latest_outcomes = Counter()
    review_attempts = Counter()

    for case in cases:
        snapshot = json.loads(case["snapshot_json"])
        recommendations = build_cross_layer_recommendations(snapshot).get(
            "recommendations", []
        )
        for recommendation in recommendations:
            recommendation_count += 1
            category = recommendation.get("category", "uncategorised")
            priority = recommendation.get("priority", "unknown")
            key = (category, priority)
            summary = category_data.setdefault(
                key,
                {
                    "category": category,
                    "priority": priority,
                    "recommendation_count": 0,
                    "reviewed_recommendation_count": 0,
                    "case_ids": set(),
                    "latest_outcome_counts": Counter(),
                    "review_attempt_outcome_counts": Counter(),
                },
            )
            summary["recommendation_count"] += 1
            summary["case_ids"].add(case["id"])
            review_key = (case["id"], recommendation.get("id", ""))
            latest = latest_reviews.get(review_key)
            if latest is not None:
                reviewed_count += 1
                summary["reviewed_recommendation_count"] += 1
                summary["latest_outcome_counts"][latest] += 1
                latest_outcomes[latest] += 1
            attempts = attempts_by_recommendation.get(review_key, Counter())
            summary["review_attempt_outcome_counts"].update(attempts)
            review_attempts.update(attempts)

    categories = []
    for key in sorted(category_data):
        item = category_data[key]
        categories.append({
            "category": item["category"],
            "priority": item["priority"],
            "case_count": len(item["case_ids"]),
            "recommendation_count": item["recommendation_count"],
            "reviewed_recommendation_count": item["reviewed_recommendation_count"],
            "pending_review_count": (
                item["recommendation_count"] - item["reviewed_recommendation_count"]
            ),
            "latest_outcome_counts": dict(sorted(item["latest_outcome_counts"].items())),
            "review_attempt_outcome_counts": dict(
                sorted(item["review_attempt_outcome_counts"].items())
            ),
        })

    return {
        "available": True,
        "cases_analysed": len(cases),
        "recommendation_count": recommendation_count,
        "reviewed_recommendation_count": reviewed_count,
        "pending_review_count": recommendation_count - reviewed_count,
        "latest_outcome_counts": dict(sorted(latest_outcomes.items())),
        "review_attempt_outcome_counts": dict(sorted(review_attempts.items())),
        "categories": categories,
        "method": (
            "Recommendations are regenerated from each saved evidence snapshot. "
            "Latest outcome counts use the most recent review per recommendation; "
            "attempt counts include every recorded review."
        ),
        "limitations": [
            "Outcomes are analyst-entered and are not independently verified.",
            "issue_resolved and no_issue_found are workflow labels, not proof of remediation.",
            "Repeated review attempts are counted separately and are not independent samples.",
            "Counts describe the newest bounded set of saved cases, not a calibrated success rate.",
            "The response omits case titles, notes, entity identifiers, and evidence payloads.",
            "No live checks, probes, external lookups, or infrastructure changes are performed.",
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }


def _empty_result(limit: int) -> dict[str, Any]:
    return {
        "available": False,
        "cases_analysed": 0,
        "recommendation_count": 0,
        "reviewed_recommendation_count": 0,
        "pending_review_count": 0,
        "latest_outcome_counts": {},
        "review_attempt_outcome_counts": {},
        "categories": [],
        "window": {"limit": limit},
        "method": "At least one saved cross-layer case is required for outcome intelligence.",
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
