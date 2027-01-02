"""Append-only analyst verification records for cross-layer recommendations."""

# ruff: noqa: I001
import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.cross_layer_cases import get_cross_layer_case_report
from app.services.cross_layer_recommendations import (
    build_cross_layer_recommendations,
)


ALLOWED_CROSS_LAYER_REVIEW_OUTCOMES = {
    "issue_resolved",
    "no_issue_found",
    "issue_still_present",
    "inconclusive",
    "not_performed",
}


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _ensure(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS cross_layer_recommendation_reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            recommendation_id TEXT NOT NULL,
            outcome TEXT NOT NULL,
            notes TEXT NOT NULL,
            evidence_after_json TEXT NOT NULL,
            recorded_at TEXT NOT NULL,
            FOREIGN KEY(case_id) REFERENCES cross_layer_cases(id)
        )"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS cross_layer_reviews_no_update
        BEFORE UPDATE ON cross_layer_recommendation_reviews
        BEGIN SELECT RAISE(ABORT, 'Cross-layer recommendation reviews are append-only.'); END"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS cross_layer_reviews_no_delete
        BEFORE DELETE ON cross_layer_recommendation_reviews
        BEGIN SELECT RAISE(ABORT, 'Cross-layer recommendation reviews are append-only.'); END"""
    )


def record_cross_layer_recommendation_review(
    case_id: int,
    recommendation_id: str,
    outcome: str,
    notes: str = "",
    evidence_after: list[dict[str, Any]] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append an analyst-supplied outcome and optional after-check evidence."""
    cleaned_id = recommendation_id.strip()
    cleaned_notes = notes.strip()
    if outcome not in ALLOWED_CROSS_LAYER_REVIEW_OUTCOMES:
        raise ValueError("Unsupported cross-layer recommendation review outcome.")
    if not cleaned_id or len(cleaned_id) > 120:
        raise ValueError("Recommendation ID must contain 1 to 120 characters.")
    if len(cleaned_notes) > 2000:
        raise ValueError("Review notes must be 2000 characters or fewer.")
    evidence = evidence_after or []
    if not isinstance(evidence, list) or len(evidence) > 50:
        raise ValueError("Evidence after must be a list containing at most 50 items.")

    report = get_cross_layer_case_report(case_id, db_path)
    recommendations = build_cross_layer_recommendations(report["snapshot"]).get(
        "recommendations", []
    )
    if not any(item.get("id") == cleaned_id for item in recommendations):
        raise ValueError("Recommendation ID does not belong to this case.")

    path = _database_path(db_path)
    now = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        row = connection.execute(
            "SELECT status FROM cross_layer_cases WHERE id = ?", (case_id,)
        ).fetchone()
        if row is None:
            raise LookupError("Cross-layer investigation case was not found.")
        if row[0] == "resolved":
            raise ValueError(
                "Reopen the cross-layer case before adding another recommendation review."
            )
        cursor = connection.execute(
            """INSERT INTO cross_layer_recommendation_reviews
            (case_id, recommendation_id, outcome, notes, evidence_after_json, recorded_at)
            VALUES (?, ?, ?, ?, ?, ?)""",
            (
                case_id,
                cleaned_id,
                outcome,
                cleaned_notes,
                json.dumps(evidence, sort_keys=True),
                now,
            ),
        )
        connection.execute(
            """INSERT INTO cross_layer_case_activity
            (case_id, activity_type, detail, created_at)
            VALUES (?, 'recommendation_review', ?, ?)""",
            (case_id, f"{cleaned_id}: {outcome}. {cleaned_notes}".strip(), now),
        )
    return {
        "id": cursor.lastrowid,
        "case_id": case_id,
        "recommendation_id": cleaned_id,
        "outcome": outcome,
        "notes": cleaned_notes,
        "evidence_after": evidence,
        "recorded_at": now,
    }


def get_cross_layer_recommendation_reviews(
    case_id: int,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Return the chronological analyst verification history for a case."""
    path = _database_path(db_path)
    if not path.exists():
        raise LookupError("Cross-layer investigation case was not found.")
    with sqlite3.connect(path) as connection:
        _ensure(connection)
        exists = connection.execute(
            "SELECT 1 FROM cross_layer_cases WHERE id = ?", (case_id,)
        ).fetchone()
        if exists is None:
            raise LookupError("Cross-layer investigation case was not found.")
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT id, case_id, recommendation_id, outcome, notes,
            evidence_after_json, recorded_at
            FROM cross_layer_recommendation_reviews WHERE case_id = ? ORDER BY id""",
            (case_id,),
        ).fetchall()
    reviews = []
    for row in rows:
        item = dict(row)
        item["evidence_after"] = json.loads(item.pop("evidence_after_json"))
        reviews.append(item)
    return {"case_id": case_id, "count": len(reviews), "reviews": reviews}
