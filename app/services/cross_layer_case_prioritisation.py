"""Transparent triage ranking for saved cross-layer investigation cases."""

# ruff: noqa: I001
import json
import os
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any

from app.services.cross_layer_recommendations import build_cross_layer_recommendations


COMPLETED_OUTCOMES = {"issue_resolved", "no_issue_found"}


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _pattern_signatures(snapshot: dict[str, Any]) -> set[tuple[str, ...]]:
    """Build privacy-preserving signatures from source/signal labels, never entities."""
    signatures = set()
    for correlation in snapshot.get("correlations", []):
        evidence = correlation.get("evidence", [])
        labels = {
            f"{item.get('source', 'unknown')}:{item.get('signal', 'unknown')}"
            for item in evidence
            if isinstance(item, dict)
        }
        if not labels:
            labels = {
                f"source:{source}"
                for source in correlation.get("sources", [])
                if isinstance(source, str)
            }
        if labels:
            signatures.add(tuple(sorted(labels)))
    return signatures


def _evidence_strength(snapshot: dict[str, Any]) -> tuple[int, list[str]]:
    """Score saved evidence breadth, not the certainty or severity of a claim."""
    score = 0
    reasons = []
    evidence_count = snapshot.get("evidence_count", 0)
    if evidence_count >= 20:
        score += 15
        reasons.append("At least 20 observations were saved (+15 evidence points).")
    elif evidence_count >= 5:
        score += 10
        reasons.append("At least 5 observations were saved (+10 evidence points).")
    elif evidence_count > 0:
        score += 5
        reasons.append("A small sample of observations was saved (+5 evidence points).")

    source_counts = snapshot.get("source_counts", {})
    source_count = sum(
        1 for count in source_counts.values()
        if isinstance(count, int) and count > 0
    )
    if source_count >= 3:
        score += 10
        reasons.append("At least 3 distinct evidence sources contributed (+10 evidence points).")
    elif source_count >= 2:
        score += 5
        reasons.append("At least 2 distinct evidence sources contributed (+5 evidence points).")

    correlation_count = snapshot.get("correlation_count", 0)
    if correlation_count:
        score += 10
        reasons.append("Cross-source entity correlations are present (+10 evidence points).")
    return min(score, 35), reasons


def prioritise_cross_layer_cases(
    limit: int = 100,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Rank saved cases using explainable evidence, review, recurrence, and status factors."""
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100.")

    path = _database_path(db_path)
    if not path.exists():
        return {
            "available": False,
            "cases_analysed": 0,
            "prioritised_case_count": 0,
            "prioritised_cases": [],
            "method": "No saved cross-layer cases are available to prioritise.",
            "root_cause_confirmed": False,
            "attack_confirmed": False,
        }

    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cross_layer_cases'"
        ).fetchone()
        if table is None:
            rows = []
        else:
            rows = connection.execute(
                """SELECT id, status, created_at, snapshot_json
                FROM cross_layer_cases ORDER BY id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        case_ids = [row["id"] for row in rows]
        reviews_by_case: dict[int, dict[str, str]] = defaultdict(dict)
        review_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'cross_layer_recommendation_reviews'"
        ).fetchone()
        if case_ids and review_table:
            placeholders = ",".join("?" for _ in case_ids)
            review_rows = connection.execute(
                f"""SELECT case_id, recommendation_id, outcome
                FROM cross_layer_recommendation_reviews
                WHERE case_id IN ({placeholders}) ORDER BY id""",
                case_ids,
            ).fetchall()
            for review in review_rows:
                reviews_by_case[review["case_id"]][review["recommendation_id"]] = (
                    review["outcome"]
                )

    if not rows:
        return {
            "available": False,
            "cases_analysed": 0,
            "prioritised_case_count": 0,
            "prioritised_cases": [],
            "method": "No saved cross-layer cases are available to prioritise.",
            "root_cause_confirmed": False,
            "attack_confirmed": False,
        }

    snapshots = {
        row["id"]: json.loads(row["snapshot_json"])
        for row in rows
    }
    signatures_by_case = {
        case_id: _pattern_signatures(snapshot)
        for case_id, snapshot in snapshots.items()
    }
    signature_cases: dict[tuple[str, ...], set[int]] = defaultdict(set)
    for case_id, signatures in signatures_by_case.items():
        for signature in signatures:
            signature_cases[signature].add(case_id)

    results = []
    for row in rows:
        case_id = row["id"]
        snapshot = snapshots[case_id]
        recommendations = build_cross_layer_recommendations(snapshot).get(
            "recommendations", []
        )
        reviews = reviews_by_case.get(case_id, {})
        pending = []
        still_present = 0
        for recommendation in recommendations:
            recommendation_id = recommendation.get("id")
            outcome = reviews.get(recommendation_id)
            if outcome not in COMPLETED_OUTCOMES:
                pending.append(recommendation_id)
            if outcome == "issue_still_present":
                still_present += 1

        evidence_score, reasons = _evidence_strength(snapshot)
        score = evidence_score
        factors = [{"factor": "evidence_strength", "points": evidence_score}]

        unresolved_points = min(len(pending) * 4, 20)
        if unresolved_points:
            score += unresolved_points
            factors.append({"factor": "unresolved_recommendations", "points": unresolved_points})
            reasons.append(
                f"{len(pending)} recommendation(s) lack a completed review "
                f"(+{unresolved_points})."
            )

        persistent_points = min(still_present * 8, 24)
        if persistent_points:
            score += persistent_points
            factors.append({"factor": "issue_still_present", "points": persistent_points})
            reasons.append(
                f"{still_present} recommendation(s) were last recorded as still present "
                f"(+{persistent_points})."
            )

        recurring = [
            signature for signature in signatures_by_case[case_id]
            if len(signature_cases[signature]) >= 2
        ]
        recurrence_points = 10 if recurring else 0
        if recurrence_points:
            score += recurrence_points
            factors.append({"factor": "recurrence", "points": recurrence_points})
            reasons.append(
                "At least one source/signal pattern appears in another saved case (+10)."
            )

        status_points = {"open": 15, "acknowledged": 8, "resolved": 0}.get(row["status"], 0)
        if status_points:
            score += status_points
            factors.append({"factor": "workflow_status", "points": status_points})
            reasons.append(f"The case is {row['status']} (+{status_points}).")

        priority = (
            "critical" if score >= 65 else
            "high" if score >= 45 else
            "medium" if score >= 25 else
            "low"
        )
        results.append({
            "case_id": case_id,
            "status": row["status"],
            "created_at": row["created_at"],
            "priority": priority,
            "priority_score": score,
            "evidence_strength_score": evidence_score,
            "recommendation_count": len(recommendations),
            "pending_recommendation_count": len(pending),
            "issue_still_present_count": still_present,
            "recurring_pattern_count": len(recurring),
            "factors": factors,
            "reasons": reasons,
        })

    results.sort(
        key=lambda item: (-item["priority_score"], item["created_at"], item["case_id"])
    )
    return {
        "available": True,
        "cases_analysed": len(rows),
        "prioritised_case_count": len(results),
        "prioritised_cases": results,
        "method": (
            "Deterministic heuristic: evidence breadth (maximum 35), unresolved "
            "recommendations (maximum 20), still-present outcomes (maximum 24), "
            "recurrence (10), and workflow status (maximum 15). Scores rank analyst "
            "review urgency; they are not probabilities or proof of impact, root cause, "
            "compromise, or attack."
        ),
        "priority_bands": {
            "critical": "65 or more",
            "high": "45 to 64",
            "medium": "25 to 44",
            "low": "below 25",
        },
        "limitations": [
            "Evidence strength measures saved observation volume and source breadth, not validity.",
            "Recommendation outcomes are analyst-entered and are not independently verified.",
            "Recurring patterns use source/signal labels and may reflect "
            "overlapping observations.",
            "Scores are workflow triage aids, not calibrated risk or attack probabilities.",
            "The response omits case titles, analyst notes, entity identifiers, "
            "and evidence payloads.",
            "No live checks, probes, external lookups, or infrastructure changes are performed.",
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
