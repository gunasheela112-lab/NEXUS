"""Enrich grouped anomaly signals with analyst review context."""

from typing import Any

from app.services.signal_reviews import get_signal_review_history


def build_review_aware_signal_report(
    signals: list[dict[str, Any]],
    db_path: str | None = None,
) -> dict[str, object]:
    """Attach latest human disposition without hiding or modifying any signal."""
    history = get_signal_review_history(limit=500, db_path=db_path)
    latest = {
        (item["entity"], item["category"], item["source"]): item
        for item in history["latest_by_signal"]
    }
    enriched: list[dict[str, Any]] = []
    reviewed_count = 0
    for signal in signals:
        item = dict(signal)
        key = (
            str(signal.get("entity", "")),
            str(signal.get("category", "")),
            str(signal.get("source", "")),
        )
        review = latest.get(key)
        item["analyst_review"] = (
            {
                "disposition": review["disposition"],
                "reviewed_at": review["reviewed_at"],
                "notes": review["notes"],
                "review_id": review["id"],
            }
            if review
            else None
        )
        item["review_context"] = (
            "Previously reviewed by an analyst; reassess this observation against current evidence."
            if review
            else "No prior analyst disposition is recorded for this exact signal."
        )
        if review:
            reviewed_count += 1
        enriched.append(item)

    return {
        "count": len(enriched),
        "reviewed_signal_count": reviewed_count,
        "unreviewed_signal_count": len(enriched) - reviewed_count,
        "signals": enriched,
        "method": (
            "Joins the latest analyst disposition by exact entity, category, and source. "
            "All current signals remain visible and their severity is unchanged."
        ),
        "limitations": [
            "Analyst dispositions are user-supplied and are not independently verified.",
            "A prior review does not establish that a later observation has the same cause.",
            (
                "Exact-string matching may not associate a signal after its identifiers "
                "or labels change."
            ),
        ],
    }
