"""Recurring-pattern intelligence across saved cross-layer investigation cases."""

import json
import os
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _case_signals(snapshot: dict[str, Any]) -> tuple[Counter, Counter]:
    """Extract source/signal labels without retaining correlated entity identifiers."""
    combinations = Counter()
    signals = Counter()
    for correlation in snapshot.get("correlations", []):
        evidence = correlation.get("evidence", [])
        labels = sorted({
            f"{item.get('source', 'unknown')}:{item.get('signal', 'unknown')}"
            for item in evidence
            if isinstance(item, dict)
        })
        if not labels:
            labels = sorted({
                f"source:{source}"
                for source in correlation.get("sources", [])
                if isinstance(source, str)
            })
        if labels:
            combinations[tuple(labels)] += 1
            signals.update(labels)
    return combinations, signals


def analyse_cross_layer_case_trends(
    limit: int = 100,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Summarise recurring patterns and review outcomes across saved cases."""
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100.")

    path = _database_path(db_path)
    if not path.exists():
        return _empty_result()

    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cross_layer_cases'"
        ).fetchone()
        if table is None:
            return _empty_result()
        cases = connection.execute(
            """SELECT id, status, created_at, snapshot_json
            FROM cross_layer_cases ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        review_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'cross_layer_recommendation_reviews'"
        ).fetchone()
        outcomes = Counter()
        if review_table and cases:
            ids = [case["id"] for case in cases]
            placeholders = ",".join("?" for _ in ids)
            review_rows = connection.execute(
                f"""SELECT outcome, COUNT(*) AS total
                FROM cross_layer_recommendation_reviews
                WHERE case_id IN ({placeholders})
                GROUP BY outcome""",
                ids,
            ).fetchall()
            outcomes.update({row["outcome"]: row["total"] for row in review_rows})

    if not cases:
        return _empty_result()

    pattern_cases: dict[tuple[str, ...], set[int]] = defaultdict(set)
    pattern_observations: Counter = Counter()
    signal_cases: dict[str, set[int]] = defaultdict(set)
    signal_observations: Counter = Counter()
    status_counts = Counter()
    first_seen = None
    last_seen = None

    for case in cases:
        case_id = case["id"]
        status_counts[case["status"]] += 1
        created_at = case["created_at"]
        first_seen = created_at if first_seen is None or created_at < first_seen else first_seen
        last_seen = created_at if last_seen is None or created_at > last_seen else last_seen
        snapshot = json.loads(case["snapshot_json"])
        patterns, signals = _case_signals(snapshot)
        for pattern, count in patterns.items():
            pattern_cases[pattern].add(case_id)
            pattern_observations[pattern] += count
        for signal, count in signals.items():
            signal_cases[signal].add(case_id)
            signal_observations[signal] += count

    recurring_patterns = [
        {
            "pattern": list(pattern),
            "case_count": len(case_ids),
            "observation_count": pattern_observations[pattern],
        }
        for pattern, case_ids in pattern_cases.items()
        if len(case_ids) >= 2
    ]
    recurring_patterns.sort(
        key=lambda item: (-item["case_count"], -item["observation_count"], item["pattern"])
    )

    recurring_signals = [
        {
            "signal": signal,
            "case_count": len(case_ids),
            "observation_count": signal_observations[signal],
        }
        for signal, case_ids in signal_cases.items()
        if len(case_ids) >= 2
    ]
    recurring_signals.sort(
        key=lambda item: (-item["case_count"], -item["observation_count"], item["signal"])
    )

    return {
        "available": True,
        "cases_analysed": len(cases),
        "window": {
            "limit": limit,
            "first_case_created_at": first_seen,
            "last_case_created_at": last_seen,
        },
        "workflow_status_counts": dict(sorted(status_counts.items())),
        "recurring_pattern_count": len(recurring_patterns),
        "recurring_patterns": recurring_patterns,
        "recurring_signal_count": len(recurring_signals),
        "recurring_signals": recurring_signals,
        "analyst_review_outcome_counts": dict(sorted(outcomes.items())),
        "method": (
            "Patterns are source/signal combinations repeated across at least two distinct "
            "saved cases. Signal counts are also grouped across distinct cases. "
            "Only the newest bounded set of saved cases is analysed."
        ),
        "limitations": [
            "Repeated patterns can arise from overlapping observations "
            "or common benign conditions.",
            "Case recurrence does not establish a shared root cause, compromise, or attack.",
            "Review outcomes are analyst-supplied and are not independently verified.",
            "The response omits case titles, notes, IP addresses, domains, and evidence payloads.",
            "This analysis uses saved snapshots only and performs no live checks "
            "or infrastructure changes.",
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }


def _empty_result() -> dict[str, Any]:
    return {
        "available": False,
        "cases_analysed": 0,
        "window": {"limit": None, "first_case_created_at": None, "last_case_created_at": None},
        "workflow_status_counts": {},
        "recurring_pattern_count": 0,
        "recurring_patterns": [],
        "recurring_signal_count": 0,
        "recurring_signals": [],
        "analyst_review_outcome_counts": {},
        "method": "At least one saved cross-layer case is required for trend analysis.",
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
