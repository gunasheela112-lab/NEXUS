"""Time-window comparisons for saved cross-layer investigation activity."""

import json
import os
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _signals(snapshot: dict[str, Any]) -> set[str]:
    """Extract non-identifying source/signal labels from a saved snapshot."""
    result = set()
    for correlation in snapshot.get("correlations", []):
        for item in correlation.get("evidence", []):
            if isinstance(item, dict):
                result.add(
                    f"{item.get('source', 'unknown')}:{item.get('signal', 'unknown')}"
                )
    return result


def analyse_cross_layer_case_activity_trends(
    limit: int = 100,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compare signal incidence in older and newer halves of saved cases."""
    if not 2 <= limit <= 100:
        raise ValueError("limit must be between 2 and 100.")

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
        rows = connection.execute(
            """SELECT id, created_at, snapshot_json FROM cross_layer_cases
            ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()

    if len(rows) < 2:
        return _empty_result(limit)

    chronological = list(reversed(rows))
    split = len(chronological) // 2
    older = chronological[:split]
    newer = chronological[split:]

    def window_summary(items: list[sqlite3.Row]) -> tuple[Counter, set[str]]:
        counts: Counter = Counter()
        for row in items:
            counts.update(_signals(json.loads(row["snapshot_json"])))
        return counts, {str(row["id"]) for row in items}

    older_counts, older_ids = window_summary(older)
    newer_counts, newer_ids = window_summary(newer)
    all_signals = sorted(set(older_counts) | set(newer_counts))
    comparisons = []
    for signal in all_signals:
        older_cases = sum(
            signal in _signals(json.loads(row["snapshot_json"])) for row in older
        )
        newer_cases = sum(
            signal in _signals(json.loads(row["snapshot_json"])) for row in newer
        )
        older_rate = older_cases / len(older)
        newer_rate = newer_cases / len(newer)
        delta = round((newer_rate - older_rate) * 100, 1)
        comparisons.append({
            "signal": signal,
            "older_case_count": older_cases,
            "older_case_rate_percent": round(older_rate * 100, 1),
            "newer_case_count": newer_cases,
            "newer_case_rate_percent": round(newer_rate * 100, 1),
            "change_percentage_points": delta,
            "direction": "increased" if delta > 0 else "decreased" if delta < 0 else "unchanged",
        })
    comparisons.sort(
        key=lambda item: (-abs(item["change_percentage_points"]), item["signal"])
    )

    return {
        "available": True,
        "cases_analysed": len(rows),
        "windows": {
            "older": {
                "case_count": len(older),
                "first_case_created_at": older[0]["created_at"],
                "last_case_created_at": older[-1]["created_at"],
            },
            "newer": {
                "case_count": len(newer),
                "first_case_created_at": newer[0]["created_at"],
                "last_case_created_at": newer[-1]["created_at"],
            },
        },
        "signal_comparisons": comparisons,
        "increased_signal_count": sum(
            item["direction"] == "increased" for item in comparisons
        ),
        "decreased_signal_count": sum(
            item["direction"] == "decreased" for item in comparisons
        ),
        "method": (
            "The newest bounded set of cases is ordered by case ID and split into "
            "older and newer chronological groups. Signal rates are the percentage "
            "of cases in each group containing a source/signal label."
        ),
        "limitations": [
            "This compares case creation order, not equal-duration calendar periods.",
            "Different window sizes are normalised using per-case rates.",
            "A change can reflect case selection or reporting-volume differences, "
            "not live conditions.",
            "Signal labels are descriptive and do not establish an attack or root cause.",
            "No case titles, notes, entity identifiers, or evidence payloads are returned.",
            "Only saved snapshots are analysed; no live checks or infrastructure changes occur.",
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }


def _empty_result(limit: int) -> dict[str, Any]:
    return {
        "available": False,
        "cases_analysed": 0,
        "windows": {
            "older": {"case_count": 0},
            "newer": {"case_count": 0},
        },
        "signal_comparisons": [],
        "increased_signal_count": 0,
        "decreased_signal_count": 0,
        "window_limit": limit,
        "method": "At least two saved cases are required for a time-window comparison.",
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
