"""Unified, read-only investigation guidance assembled from NEXUS evidence."""

from pathlib import Path
from typing import Any

from app.services.diagnostics import build_diagnostic_recommendations, get_diagnostic_history
from app.services.incident_intelligence import build_incident_intelligence
from app.services.investigation_cases import list_investigation_cases
from app.services.root_cause import analyse_root_causes


def build_investigation_assistant(
    db_path: str | Path | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Build a prioritised analyst workflow; never execute checks or change case state."""
    root_causes = analyse_root_causes(db_path=db_path)
    diagnostics = build_diagnostic_recommendations(db_path=db_path)
    incidents = build_incident_intelligence(db_path=db_path, limit=limit)
    cases = list_investigation_cases(db_path=db_path)
    history = get_diagnostic_history(limit=limit, db_path=db_path)

    actions: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for hypothesis in root_causes.get("hypotheses", []):
        for check in hypothesis.get("recommended_checks", []):
            key = ("root_cause_check", str(check))
            if key in seen:
                continue
            seen.add(key)
            actions.append({
                "action_type": "root_cause_check",
                "priority": "high" if hypothesis.get("confidence") == "moderate" else "normal",
                "instruction": str(check),
                "reason": str(hypothesis.get("title", "Unconfirmed hypothesis")),
                "evidence": list(hypothesis.get("supporting_evidence", [])),
                "hypothesis_id": hypothesis.get("hypothesis_id"),
                "requires_analyst_action": True,
            })

    for recommendation in diagnostics.get("recommendations", []):
        key = ("diagnostic_recommendation", str(recommendation.get("diagnostic_key", "")))
        if key in seen:
            continue
        seen.add(key)
        actions.append({
            "action_type": "diagnostic_recommendation",
            "priority": recommendation.get("priority", "normal"),
            "instruction": recommendation.get("title", "Review diagnostic recommendation"),
            "reason": recommendation.get("purpose", ""),
            "evidence": recommendation.get("evidence", []),
            "diagnostic_key": recommendation.get("diagnostic_key"),
            "entity": recommendation.get("entity"),
            "requires_analyst_action": True,
            "steps": recommendation.get("steps", []),
            "safety": recommendation.get("safety", "Perform only authorised, read-only checks."),
        })

    actions.sort(
        key=lambda item: (
            {"critical": 0, "high": 1, "normal": 2, "low": 3}.get(
                str(item.get("priority", "normal")), 4
            ),
            str(item.get("action_type", "")),
            str(item.get("instruction", "")),
        )
    )
    open_cases = [
        {
            "id": case.get("id"),
            "title": case.get("title"),
            "status": case.get("status"),
            "created_at": case.get("created_at"),
            "updated_at": case.get("updated_at"),
        }
        for case in cases.get("cases", [])
        if case.get("status") != "resolved"
    ]
    return {
        "available": bool(actions or open_cases or incidents.get("available")),
        "generated_at": incidents.get("generated_at"),
        "summary": {
            "hypotheses": root_causes.get("hypothesis_count", 0),
            "diagnostic_recommendations": diagnostics.get("count", 0),
            "open_cases": len(open_cases),
            "recent_diagnostic_outcomes": history.get("count", 0),
            "timeline_events": incidents.get("count", 0),
        },
        "actions": actions[:100],
        "open_cases": open_cases[:100],
        "recent_diagnostic_outcomes": history.get("records", [])[:limit],
        "root_cause_hypotheses": root_causes.get("hypotheses", []),
        "evidence_sources": [
            "root_cause_analysis",
            "diagnostic_recommendations",
            "investigation_cases",
            "diagnostic_outcomes",
            "incident_timeline",
        ],
        "execution_mode": "analyst_guided_read_only",
        "attack_confirmed": False,
        "root_cause_confirmed": False,
        "limitations": [
            "Recommendations are guidance only; NEXUS does not execute diagnostic checks.",
            "Analysts must verify authorisation and perform checks using approved procedures.",
            "A diagnostic outcome is manually recorded and is not independently verified by NEXUS.",
            "Current anomaly and risk entries in the incident timeline are request-time snapshots.",
            "Shared identifiers or timestamps do not prove a common cause or compromise.",
            "Case status changes and notes require separate explicit analyst actions.",
        ],
    }
