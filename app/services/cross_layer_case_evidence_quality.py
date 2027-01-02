"""Evidence coverage and source-agreement indicators for saved cross-layer cases."""

# ruff: noqa: I001

import json
import os
import sqlite3
from pathlib import Path
from typing import Any


EXPECTED_SOURCES = (
    "dns_answer",
    "lan_discovery",
    "service_exposure",
    "health_alert",
    "security_event",
)


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def assess_cross_layer_evidence_quality(
    limit: int = 100,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Describe evidence breadth and independent-source agreement without probabilities."""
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
        rows = connection.execute(
            """SELECT id, status, created_at, snapshot_json
            FROM cross_layer_cases ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()

    if not rows:
        return _empty_result(limit)

    assessments = []
    source_totals = {source: 0 for source in EXPECTED_SOURCES}
    coverage_counts = {"limited": 0, "moderate": 0, "broad": 0}
    agreement_case_count = 0
    correlation_total = 0
    multi_source_correlation_total = 0
    for row in rows:
        snapshot = json.loads(row["snapshot_json"])
        source_counts = snapshot.get("source_counts", {})
        present_sources = sorted(
            source for source in EXPECTED_SOURCES
            if isinstance(source_counts.get(source), int) and source_counts[source] > 0
        )
        for source in present_sources:
            source_totals[source] += 1

        source_count = len(present_sources)
        breadth = (
            "broad" if source_count >= 4
            else "moderate" if source_count >= 2
            else "limited"
        )
        coverage_counts[breadth] += 1

        correlations = snapshot.get("correlations", [])
        multi_source = 0
        for correlation in correlations:
            sources = correlation.get("sources", [])
            distinct_sources = {
                source for source in sources if source in EXPECTED_SOURCES
            }
            if len(distinct_sources) >= 2:
                multi_source += 1
        correlation_count = len(correlations)
        if multi_source:
            agreement_case_count += 1
        correlation_total += correlation_count
        multi_source_correlation_total += multi_source

        assessments.append({
            "case_id": row["id"],
            "status": row["status"],
            "created_at": row["created_at"],
            "evidence_count": snapshot.get("evidence_count", 0),
            "source_count": source_count,
            "available_sources": present_sources,
            "coverage_band": breadth,
            "correlation_count": correlation_count,
            "multi_source_correlation_count": multi_source,
            "source_agreement": (
                "observed" if multi_source else
                "not_observed" if correlation_count else "not_assessable"
            ),
            "conflicting_observations": {
                "status": "not_assessed",
                "reason": (
                    "Saved case snapshots do not contain a validated contradiction "
                    "model for comparing opposing observations."
                ),
            },
        })

    return {
        "available": True,
        "cases_analysed": len(rows),
        "summary": {
            "coverage_band_case_counts": coverage_counts,
            "source_case_counts": source_totals,
            "cases_with_multi_source_agreement": agreement_case_count,
            "correlation_count": correlation_total,
            "multi_source_correlation_count": multi_source_correlation_total,
        },
        "case_assessments": assessments,
        "method": (
            "Coverage bands count distinct available observation-source categories. "
            "Source agreement means an existing entity correlation contains at least "
            "two distinct known source categories."
        ),
        "interpretation": {
            "coverage_bands": (
                "Limited: one source; moderate: two or three; broad: four or five."
            ),
            "source_agreement": (
                "Agreement indicates cross-source co-observation only, not independent "
                "verification or proof that observations describe the same event."
            ),
            "confidence": (
                "No numeric confidence or attack probability is calculated."
            ),
            "conflicts": (
                "Contradictory observations are not assessed because the saved evidence "
                "model does not define validated opposing-signal pairs."
            ),
        },
        "limitations": [
            "Source availability does not establish observation completeness or accuracy.",
            "Different sources may share upstream data or reflect the same underlying event.",
            "IP-based correlation can be ambiguous because of NAT, proxies, CDNs, "
            "and address reuse.",
            "Evidence volume is not evidence reliability.",
            "The response omits entity identifiers, case titles, notes, and evidence payloads.",
            "Only saved snapshots are analysed; no live checks or infrastructure changes occur.",
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }


def _empty_result(limit: int) -> dict[str, Any]:
    return {
        "available": False,
        "cases_analysed": 0,
        "window_limit": limit,
        "summary": {
            "coverage_band_case_counts": {"limited": 0, "moderate": 0, "broad": 0},
            "source_case_counts": {source: 0 for source in EXPECTED_SOURCES},
            "cases_with_multi_source_agreement": 0,
            "correlation_count": 0,
            "multi_source_correlation_count": 0,
        },
        "case_assessments": [],
        "method": "At least one saved cross-layer case is required for evidence assessment.",
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
