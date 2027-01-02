"""Recurring DNS investigation patterns across saved case snapshots."""

import sqlite3
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from app.services.dns_investigation_cases import _path, list_dns_investigation_cases

IGNORED_DIAGNOSES = {
    "insufficient_evidence",
    "insufficient_or_inconclusive_evidence",
    "insufficient_or_inconclusive_evidence",
    "no_failure_pattern_observed",
}


def _case_signatures(case: dict[str, Any]) -> tuple[dict[str, str], set[str]]:
    """Extract aggregate pattern labels without returning resolver/domain identifiers."""
    evidence = case.get("evidence", {})
    components = evidence.get("components", {})
    diagnosis = components.get("failure_diagnosis", {}).get("diagnosis")
    signatures: dict[str, str] = {}

    if diagnosis and diagnosis not in IGNORED_DIAGNOSES:
        signatures[f"diagnosis:{diagnosis}"] = diagnosis

    for finding in components.get("failure_diagnosis", {}).get("findings", []):
        finding_type = finding.get("type")
        if finding_type:
            signatures[f"finding:{finding_type}"] = finding_type

    for finding in components.get("resolver_reliability", {}).get("findings", []):
        signal = finding.get("signal")
        if signal:
            signatures[f"reliability:{signal}"] = signal

    for finding in evidence.get("corroborated_findings", []):
        finding_type = finding.get("type")
        if finding_type:
            signatures[f"corroborated:{finding_type}"] = finding_type

    categories = {
        item.get("category")
        for item in case.get("recommendations", {}).get("recommendations", [])
        if item.get("category")
    }
    return signatures, categories


def analyse_dns_case_trends(
    limit: int = 100,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Summarise repeated DNS pattern labels across saved cases, not raw identifiers."""
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100.")

    saved = list_dns_investigation_cases(db_path)
    cases = saved["cases"][:limit]
    if not cases:
        return {
            "available": False,
            "cases_analysed": 0,
            "recurring_patterns": [],
            "recommendation_category_trends": [],
            "review_outcome_counts": {},
            "limitations": [
                "No saved DNS investigation cases are available.",
                "At least two cases with the same pattern label are required to report recurrence.",
            ],
        }

    pattern_cases: dict[str, list[dict[str, Any]]] = defaultdict(list)
    category_cases: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for case in cases:
        signatures, categories = _case_signatures(case)
        for key, label in signatures.items():
            pattern_cases[key].append({"case": case, "label": label})
        for category in categories:
            category_cases[category].append({"case": case, "label": category})

    reviews_by_case: dict[int, list[str]] = defaultdict(list)
    path = _path(db_path)
    if path.exists():
        with sqlite3.connect(path) as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS dns_case_recommendation_reviews (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id INTEGER NOT NULL,
                    recommendation_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    evidence_after_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    FOREIGN KEY(case_id) REFERENCES dns_investigation_cases(id)
                )"""
            )
            case_ids = [case["id"] for case in cases]
            placeholders = ",".join("?" for _ in case_ids)
            rows = connection.execute(
                f"""SELECT case_id, outcome FROM dns_case_recommendation_reviews
                WHERE case_id IN ({placeholders}) ORDER BY id""",
                case_ids,
            ).fetchall()
        for case_id, outcome in rows:
            reviews_by_case[case_id].append(outcome)

    review_counts = Counter(
        outcome for outcomes in reviews_by_case.values() for outcome in outcomes
    )

    def summarise_groups(groups: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
        results = []
        for key, entries in groups.items():
            if len(entries) < 2:
                continue
            matched = [entry["case"] for entry in entries]
            status_counts = Counter(case["status"] for case in matched)
            results.append({
                "pattern": entries[0]["label"],
                "case_count": len(matched),
                "case_ids": [case["id"] for case in matched],
                "status_counts": dict(sorted(status_counts.items())),
                "first_case_created": min(case["created_at"] for case in matched),
                "last_case_created": max(case["created_at"] for case in matched),
            })
        return sorted(results, key=lambda item: (-item["case_count"], item["pattern"]))

    recurring = summarise_groups(pattern_cases)
    category_trends = summarise_groups(category_cases)
    return {
        "available": True,
        "cases_analysed": len(cases),
        "recurring_pattern_count": len(recurring),
        "recurring_patterns": recurring,
        "recommendation_category_trends": category_trends,
        "review_outcome_counts": dict(sorted(review_counts.items())),
        "method": (
            "Counts repeated diagnosis, finding, reliability-signal, and recommendation "
            "category labels across saved case snapshots. Case IDs are included for "
            "local traceability; resolver and domain identifiers are not returned."
        ),
        "limitations": [
            "A repeated label across cases indicates recurrence in saved observations, not a confirmed common cause.",
            "Cases may overlap in time or originate from the same imported DNS dataset.",
            "A pattern is listed as recurring only when it appears in at least two saved cases.",
            "Recommendation review outcomes are analyst-supplied and are not independently verified.",
            "This analysis does not reprocess live DNS traffic, execute probes, or change infrastructure.",
        ],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
