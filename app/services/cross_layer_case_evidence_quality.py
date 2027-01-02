"""Evidence coverage and source-agreement indicators for saved cross-layer cases."""

# ruff: noqa: I001

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CONFLICT_WINDOW_SECONDS = 900

EXPECTED_SOURCES = (
    "dns_answer",
    "lan_discovery",
    "service_exposure",
    "health_alert",
    "security_event",
)


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _detect_explicit_observation_conflicts(
    correlations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Flag differing values for the same explicit field across sources and time."""
    conflicts = []
    for correlation in correlations:
        evidence = correlation.get("evidence", [])
        grouped: dict[str, list[dict[str, Any]]] = {}
        for item in evidence:
            key = item.get("observation_key")
            value = item.get("observation_value")
            timestamp = item.get("timestamp")
            source = item.get("source")
            if (
                isinstance(key, str) and key.strip()
                and isinstance(value, (str, int, float, bool))
                and isinstance(timestamp, str)
                and isinstance(source, str) and source in EXPECTED_SOURCES
            ):
                try:
                    observed_at = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                    if observed_at.tzinfo is None:
                        observed_at = observed_at.replace(tzinfo=timezone.utc)
                    observed_at = observed_at.astimezone(__import__("datetime").timezone.utc)
                except ValueError:
                    continue
                grouped.setdefault(key.strip(), []).append({
                    "value": str(value).strip().casefold(),
                    "source": source,
                    "timestamp": observed_at,
                })

        for key, observations in grouped.items():
            distinct_values = {item["value"] for item in observations}
            distinct_sources = {item["source"] for item in observations}
            times = [item["timestamp"] for item in observations]
            if (
                len(distinct_values) < 2
                or len(distinct_sources) < 2
                or (max(times) - min(times)).total_seconds() > CONFLICT_WINDOW_SECONDS
            ):
                continue
            conflicts.append({
                "observation_key": key,
                "source_categories": sorted(distinct_sources),
                "observation_count": len(observations),
                "time_window_seconds": int((max(times) - min(times)).total_seconds()),
                "status": "potential_conflict_needs_review",
                "interpretation": (
                    "Different sources reported different values for the same explicit "
                    "field within the comparison window. Validate timing, scope, and "
                    "source reliability before deciding whether this is a true conflict."
                ),
            })
    return conflicts


def _assess_observation_quality(
    correlations: list[dict[str, Any]],
) -> dict[str, Any]:
    """Summarise timestamp coverage and repeated labels without scoring trust."""
    observations = [
        item
        for correlation in correlations
        for item in correlation.get("evidence", [])
        if isinstance(item, dict)
    ]
    timestamped = 0
    valid_timestamps = 0
    timestamp_values = []
    identity_counts: dict[tuple[str, str, str], int] = {}
    for item in observations:
        timestamp = item.get("timestamp")
        source = item.get("source")
        signal = item.get("signal")
        if isinstance(timestamp, str) and timestamp.strip():
            timestamped += 1
            try:
                parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=__import__("datetime").timezone.utc)
                parsed = parsed.astimezone(__import__("datetime").timezone.utc)
            except ValueError:
                parsed = None
            if parsed is not None:
                valid_timestamps += 1
                timestamp_values.append(parsed)
        if isinstance(source, str) and isinstance(signal, str):
            key = (source, signal, str(timestamp or ""))
            identity_counts[key] = identity_counts.get(key, 0) + 1

    repeated_groups = sum(count > 1 for count in identity_counts.values())
    repeated_observations = sum(
        count - 1 for count in identity_counts.values() if count > 1
    )
    total = len(observations)
    if total == 0:
        timestamp_status = "not_assessable"
    elif valid_timestamps == total:
        timestamp_status = "complete"
    elif valid_timestamps:
        timestamp_status = "partial"
    else:
        timestamp_status = "missing_or_invalid"

    return {
        "observation_count": total,
        "timestamp_quality": {
            "status": timestamp_status,
            "timestamped_count": timestamped,
            "valid_timestamp_count": valid_timestamps,
            "missing_or_invalid_count": total - valid_timestamps,
        },
        "repetition": {
            "repeated_label_groups": repeated_groups,
            "additional_repeated_observations": repeated_observations,
            "interpretation": (
                "Repeated source/signal/timestamp labels may reflect duplicate "
                "collection or repeated reporting; they are not independent evidence."
            ),
        },
        "source_reliability": {
            "status": "not_assessed",
            "reason": (
                "Saved snapshots do not contain validated source-authenticity, "
                "integrity, or calibration metadata."
            ),
        },
        "time_span": (
            {
                "seconds": int(
                    (max(timestamp_values) - min(timestamp_values)).total_seconds()
                )
            }
            if len(timestamp_values) >= 2 else None
        ),
    }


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
    conflict_case_count = 0
    conflict_total = 0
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
        detected_conflicts = _detect_explicit_observation_conflicts(correlations)
        observation_quality = _assess_observation_quality(correlations)
        if detected_conflicts:
            conflict_case_count += 1
            conflict_total += len(detected_conflicts)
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
            "observation_quality": observation_quality,
            "conflicting_observations": {
                "status": (
                    "potential_conflict_needs_review"
                    if detected_conflicts else "not_observed_or_not_assessable"
                ),
                "conflict_count": len(detected_conflicts),
                "items": detected_conflicts,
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
            "cases_with_potential_conflicts": conflict_case_count,
            "potential_conflict_count": conflict_total,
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
                "No numeric confidence or attack probability is calculated. Timestamp "
                "coverage and repeated labels describe data quality only."
            ),
            "source_reliability": (
                "Not assessed: source authenticity and integrity metadata are unavailable."
            ),
            "conflicts": (
                "Only explicit observation_key/value fields with timestamps from at "
                "least two known sources are compared within a 15-minute window. "
                "Different values are review flags, not proof of contradiction."
            ),
        },
        "limitations": [
            "Source availability does not establish observation completeness or accuracy.",
            "Different sources may share upstream data or reflect the same underlying event.",
            "IP-based correlation can be ambiguous because of NAT, proxies, CDNs, "
            "and address reuse.",
            "Evidence volume is not evidence reliability.",
            "Potential conflicts are detected only when explicit comparable values and "
            "timestamps are present; older snapshots may not contain these fields.",
            "A 15-minute comparison window is a triage heuristic, not a protocol rule.",
            "Repeated source/signal/timestamp labels may be duplicate collection, not "
            "independent corroboration.",
            "Timestamp presence does not prove clock synchronisation or timestamp accuracy.",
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
            "cases_with_potential_conflicts": 0,
            "potential_conflict_count": 0,
        },
        "case_assessments": [],
        "method": "At least one saved cross-layer case is required for evidence assessment.",
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
