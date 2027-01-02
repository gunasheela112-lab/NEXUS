"""Network information and monitoring history API routes."""

# ruff: noqa: I001

from fastapi import APIRouter, Depends, HTTPException, Query

from app.core.auth import require_operator_role
from pydantic import BaseModel, Field, field_validator

from app.services.alerts import evaluate_health_alerts, get_alert_history
from app.services.anomalies import build_behavioural_anomalies
from app.services.baselines import analyse_network_baselines
from app.services.case_activity import get_case_activity, record_case_activity
from app.services.connectivity import get_connectivity_checks
from app.services.cross_layer_investigation import build_cross_layer_investigation
from app.services.cross_layer_recommendations import build_cross_layer_recommendations
from app.services.cross_layer_case_reports import build_cross_layer_case_report
from app.services.cross_layer_case_prioritisation import prioritise_cross_layer_cases
from app.services.cross_layer_case_trends import analyse_cross_layer_case_trends
from app.services.cross_layer_case_outcomes import analyse_cross_layer_recommendation_outcomes
from app.services.cross_layer_dashboard import build_cross_layer_dashboard_summary
from app.services.cross_layer_case_activity_trends import analyse_cross_layer_case_activity_trends
from app.services.cross_layer_case_evidence_quality import assess_cross_layer_evidence_quality
from app.services.cross_layer_recommendation_reviews import (
    get_cross_layer_recommendation_reviews,
    record_cross_layer_recommendation_review,
)
from app.services.cross_layer_cases import (
    create_cross_layer_case,
    get_cross_layer_case_activity,
    get_cross_layer_case_report,
    list_cross_layer_cases,
    record_cross_layer_case_activity,
    update_cross_layer_case_status,
    verify_cross_layer_case_provenance,
)
from app.services.correlation import build_correlation_analysis
from app.services.dns_reliability import analyse_dns_resolver_reliability
from app.services.dns_diagnosis import diagnose_dns_failures
from app.services.dns_case_trends import analyse_dns_case_trends
from app.services.dns_case_prioritisation import prioritise_dns_investigation_cases
from app.services.dns_profile import profile_dns_query_behaviour
from app.services.dns_intelligence_correlation import correlate_dns_intelligence
from app.services.dns_investigation import build_dns_investigation_recommendations
from app.services.dns_investigation_cases import (
    build_dns_investigation_case_report,
    create_dns_investigation_case,
    get_dns_case_activity,
    get_dns_recommendation_reviews,
    list_dns_investigation_cases,
    record_dns_case_activity,
    record_dns_recommendation_review,
    update_dns_investigation_case_status,
)
from app.services.dns_intelligence import (
    analyse_dns_intelligence,
    get_dns_query_history,
    record_dns_query_events,
)
from app.services.device_intelligence import build_device_intelligence
from app.services.diagnostics import (
    build_diagnostic_recommendations,
    get_diagnostic_history,
    record_diagnostic_outcome,
)
from app.services.discovery import discover_private_network
from app.services.discovery_history import (
    get_discovery_events,
    get_discovery_history,
    record_discovery_observation,
)
from app.services.events import detect_network_events
from app.services.exposure_intelligence import build_service_exposure_intelligence
from app.services.health_history import get_health_check_history, record_health_check
from app.services.history import get_network_snapshots, save_network_snapshot
from app.services.inventory import get_inventory_history, record_inventory_observation
from app.services.incident_intelligence import build_incident_intelligence
from app.services.investigation_cases import (
    create_investigation_case,
    list_investigation_cases,
    update_investigation_case_status,
)
from app.services.investigation_report import build_investigation_report
from app.services.network import get_network_interfaces
from app.services.network_behaviour import build_network_behaviour_intelligence
from app.services.network_context import get_network_context
from app.services.network_health import get_network_health
from app.services.infrastructure_intelligence import build_infrastructure_intelligence
from app.services.infrastructure_history import (
    get_infrastructure_assessment_history,
    record_infrastructure_assessment,
)
from app.services.network_integrity import analyse_network_integrity
from app.services.network_integrity_history import (
    get_network_integrity_history,
    record_network_integrity_assessment,
)
from app.services.network_degradation import analyse_network_degradation
from app.services.network_behaviour_trends import analyse_network_behaviour_trends
from app.services.root_cause import analyse_root_causes
from app.services.investigation_assistant import build_investigation_assistant
from app.services.network_performance import measure_network_performance
from app.services.risk import build_risk_priorities
from app.services.signal_quality import build_signal_quality_report
from app.services.signal_reviews import (
    ALLOWED_DISPOSITIONS,
    get_signal_review_history,
    record_signal_review,
)
from app.services.signal_review_intelligence import build_review_aware_signal_report
from app.services.signal_review_summary import build_signal_review_summary
from app.services.security_assessment import assess_network_events
from app.services.security_event_intelligence import analyse_security_events
from app.services.security_dns_correlation import correlate_security_events_with_dns
from app.services.service_profiles import get_latest_device_roles, get_latest_service_profiles
from app.services.topology import get_latest_network_topology
from app.services.topology_intelligence import build_topology_intelligence
from app.services.traffic import compare_network_snapshots
from app.services.traffic_intelligence import analyse_traffic_intelligence
from app.services.traffic_behaviour import analyse_traffic_behaviour
from app.services.threat_intelligence import (
    get_threat_indicators,
    import_threat_indicators,
    match_threat_indicators,
    match_threat_indicators_against_events,
)

router = APIRouter(
    prefix="/api/v1/network",
    tags=["Network"],
    dependencies=[Depends(require_operator_role("analyst"))],
)


class DiagnosticOutcomeRequest(BaseModel):
    """Manually recorded result of an authorised diagnostic check."""

    diagnostic_key: str = Field(min_length=1, max_length=200)
    entity: str = Field(min_length=1, max_length=200)
    outcome: str
    notes: str = Field(default="", max_length=2000)
    evidence_before: list[dict[str, object]] = Field(default_factory=list, max_length=50)


class InvestigationCaseRequest(BaseModel):
    """User-provided case title and optional investigation notes."""

    title: str = Field(min_length=1, max_length=120)
    notes: str = Field(default="", max_length=2000)


class DNSInvestigationCaseRequest(BaseModel):
    """Create a DNS case from the current imported evidence."""

    title: str = Field(min_length=1, max_length=120)
    notes: str = Field(default="", max_length=2000)
    limit: int = Field(default=500, ge=1, le=500)
    window_seconds: int = Field(default=3600, ge=60, le=86400)


class DNSInvestigationCaseStatusRequest(BaseModel):
    """Explicit DNS case workflow status update."""

    status: str


class DNSInvestigationCaseNoteRequest(BaseModel):
    """Append an analyst note to a DNS case."""

    note: str = Field(min_length=1, max_length=2000)


class DNSRecommendationReviewRequest(BaseModel):
    """Record the manual result of one DNS investigation recommendation."""

    recommendation_id: str = Field(min_length=1, max_length=120)
    outcome: str = Field(min_length=1, max_length=40)
    notes: str = Field(default="", max_length=2000)
    evidence_after: list[dict[str, object]] = Field(default_factory=list, max_length=50)

    @field_validator("recommendation_id", "outcome", "notes", mode="before")
    @classmethod
    def trim_dns_review_text(cls, value: object) -> object:
        """Trim surrounding whitespace while preserving Pydantic type validation."""
        return value.strip() if isinstance(value, str) else value


class InvestigationCaseStatusRequest(BaseModel):
    """Explicit case workflow status update."""

    status: str

class AnomalySignalReviewRequest(BaseModel):
    """Analyst-supplied disposition for an exact grouped anomaly signal."""

    entity: str = Field(min_length=1, max_length=200)
    category: str = Field(min_length=1, max_length=200)
    source: str = Field(min_length=1, max_length=200)
    disposition: str = Field(min_length=1, max_length=40)
    notes: str = Field(default="", max_length=2000)

    @field_validator("entity", "category", "source", "disposition", "notes", mode="before")
    @classmethod
    def trim_review_text(cls, value: object) -> object:
        """Trim surrounding whitespace while leaving type checks to Pydantic."""
        return value.strip() if isinstance(value, str) else value

    @field_validator("disposition")
    @classmethod
    def validate_review_disposition(cls, value: str) -> str:
        """Accept only the documented analyst review labels."""
        if value not in ALLOWED_DISPOSITIONS:
            raise ValueError("Unsupported analyst review disposition.")
        return value


class InvestigationCaseNoteRequest(BaseModel):
    """Analyst-authored note appended to a case activity timeline."""

    note: str = Field(min_length=1, max_length=2000)


class DNSQueryImportRequest(BaseModel):
    """Bounded batch of operator-supplied DNS query metadata."""

    events: list[dict[str, object]] = Field(min_length=1, max_length=500)


class ThreatIndicatorImportRequest(BaseModel):
    """Bounded batch of externally sourced threat indicators."""

    indicators: list[dict[str, object]] = Field(min_length=1, max_length=500)


class SecurityEventAnalysisRequest(BaseModel):
    """A bounded batch of structured security events supplied for analysis."""

    events: list[dict[str, object]] = Field(min_length=1, max_length=500)





class CrossLayerInvestigationRequest(BaseModel):
    """Optional, bounded security-event metadata for a unified investigation."""

    events: list[dict[str, object]] = Field(default_factory=list, max_length=500)





class CrossLayerCaseRequest(BaseModel):
    """Create a saved cross-layer case from supplied security events."""

    title: str = Field(min_length=1, max_length=120)
    notes: str = Field(default="", max_length=2000)
    events: list[dict[str, object]] = Field(default_factory=list, max_length=500)


class CrossLayerCaseStatusRequest(BaseModel):
    """Explicit cross-layer case workflow status change."""

    status: str


class CrossLayerCaseNoteRequest(BaseModel):
    """Append an analyst note to a cross-layer case."""

    note: str = Field(min_length=1, max_length=2000)


class CrossLayerRecommendationReviewRequest(BaseModel):
    """Record a manual verification outcome for one saved recommendation."""

    recommendation_id: str = Field(min_length=1, max_length=120)
    outcome: str = Field(min_length=1, max_length=40)
    notes: str = Field(default="", max_length=2000)
    evidence_after: list[dict[str, object]] = Field(default_factory=list, max_length=50)


class NetworkBehaviourRequest(SecurityEventAnalysisRequest):
    """Security events with optional operator-trusted source annotations."""

    trusted_sources: list[str] = Field(default_factory=list, max_length=50)


class NetworkIntegrityRequest(BaseModel):
    """Bounded operator-supplied gateway, DHCP, and ARP observations."""

    observations: list[dict[str, object]] = Field(min_length=1, max_length=500)
    expected_gateway: str | None = None
    trusted_dhcp_servers: list[str] = Field(default_factory=list, max_length=50)


class DiscoveryRequest(BaseModel):
    """Explicitly scoped and authorised LAN discovery request."""

    subnet: str
    authorised: bool = False
    ports: list[int] = Field(default=[22, 80, 443, 8080], max_length=8)


@router.post("/discovery")
def discover_network(request: DiscoveryRequest) -> dict[str, object]:
    """Discover responsive hosts in an explicitly authorised private subnet."""
    try:
        result = discover_private_network(
            request.subnet,
            authorised=request.authorised,
            ports=tuple(request.ports),
        )
        result["history"] = record_discovery_observation(result)
        return result
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/discovery/history")
def list_discovery_history() -> dict[str, object]:
    """Return historical results from completed authorised LAN discovery scans."""
    return get_discovery_history()


@router.get("/context")
def get_local_network_context() -> dict[str, object]:
    """Return configured local gateway and DNS settings without probing them."""
    return get_network_context()


@router.get("/health/context")
def get_local_network_health(
    domain: str = Query(default="example.com", min_length=1, max_length=253),
) -> dict[str, object]:
    """Check configured gateway and DNS resolver health with bounded read-only probes."""
    try:
        return get_network_health(domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/security/network-integrity/history")
def save_network_integrity_assessment(
    request: NetworkIntegrityRequest,
) -> dict[str, object]:
    """Analyse and explicitly save supplied integrity metadata in local SQLite."""
    try:
        return record_network_integrity_assessment(
            request.observations,
            expected_gateway=request.expected_gateway,
            trusted_dhcp_servers=request.trusted_dhcp_servers,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security/network-integrity/history")
def list_network_integrity_assessments(
    limit: int = Query(default=20, ge=1, le=100),
) -> dict[str, object]:
    """Return explicitly saved local network-integrity assessments."""
    return get_network_integrity_history(limit=limit)


@router.post("/security/network-integrity")
def analyse_supplied_network_integrity(
    request: NetworkIntegrityRequest,
) -> dict[str, object]:
    """Review supplied gateway, DHCP, and ARP metadata without active probing."""
    try:
        return analyse_network_integrity(
            request.observations,
            expected_gateway=request.expected_gateway,
            trusted_dhcp_servers=request.trusted_dhcp_servers,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/performance")
def get_network_performance(
    samples: int = Query(default=3, ge=1, le=5),
    interval_seconds: float = Query(default=0.1, ge=0, le=1),
) -> dict[str, object]:
    """Measure bounded TCP latency and connection-failure ratios."""
    return measure_network_performance(samples=samples, interval_seconds=interval_seconds)


@router.get("/interfaces")
def list_network_interfaces() -> dict[str, object]:
    """List local network interfaces and their IP addresses and traffic counters."""
    return {"interfaces": get_network_interfaces()}


@router.get("/inventory")
def list_network_inventory() -> dict[str, object]:
    """Return a normalised inventory of locally observed network interfaces."""
    interfaces = get_network_interfaces()
    devices = [
        {
            "identity": interface.get("mac_address") or f"interface:{interface['name']}",
            "interface": interface["name"],
            "mac_address": interface.get("mac_address"),
            "ip_addresses": [
                address["address"]
                for address in interface.get("addresses", [])
                if address.get("family") in ("IPv4", "IPv6")
            ],
            "status": "up" if interface.get("is_up") else "down",
            "speed_mbps": interface.get("speed_mbps", 0),
        }
        for interface in interfaces
    ]
    return {"devices": devices, "count": len(devices)}


@router.post("/inventory/scan")
def record_network_inventory() -> dict[str, object]:
    """Record a read-only observation of currently visible local interfaces."""
    interfaces = get_network_interfaces()
    return record_inventory_observation(interfaces)


@router.get("/inventory/device-intelligence")
def get_inventory_device_intelligence() -> dict[str, object]:
    """Return local device identity profiles and observed behaviour changes."""
    return build_device_intelligence()


@router.get("/inventory/history")
def list_network_inventory_history() -> dict[str, object]:
    """Return first-seen, last-seen, and latest-scan presence for interfaces."""
    return get_inventory_history()


@router.get("/connectivity")
def check_network_connectivity(record: bool = Query(default=True)) -> dict[str, object]:
    """Check TCP reachability and connection latency to known public endpoints."""
    checks = get_connectivity_checks()
    saved = record_health_check(checks) if record else None
    alert_result = evaluate_health_alerts(checks) if record else None
    return {
        "checks": checks,
        "reachable_count": sum(check["reachable"] is True for check in checks),
        "total_count": len(checks),
        "history": saved,
        "alerts": alert_result,
    }


@router.get("/diagnostics")
def get_network_diagnostic_plan() -> dict[str, object]:
    """Return prioritised, read-only diagnostic recommendations."""
    return build_diagnostic_recommendations()


@router.get("/diagnostics/history")
def list_network_diagnostic_history(
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, object]:
    """Return manually recorded diagnostic outcomes."""
    return get_diagnostic_history(limit=limit)


@router.post("/diagnostics/outcomes")
def create_network_diagnostic_outcome(
    request: DiagnosticOutcomeRequest,
) -> dict[str, object]:
    """Record a user-observed result; this endpoint does not execute a test."""
    try:
        return record_diagnostic_outcome(
            request.diagnostic_key,
            request.entity,
            request.outcome,
            request.notes,
            request.evidence_before,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/correlation")
def get_network_correlations() -> dict[str, object]:
    """Correlate exact shared identifiers across independent observation sources."""
    return build_correlation_analysis()


@router.get("/alerts")
def list_network_alerts(
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, object]:
    """Return active alerts and recent trigger/recovery events."""
    return get_alert_history(limit=limit)


@router.get("/risk/priorities")
def get_network_risk_priorities() -> dict[str, object]:
    """Return explainable risk priorities from recorded local evidence."""
    return build_risk_priorities()


@router.get("/anomalies/quality")
def get_anomaly_signal_quality() -> dict[str, object]:
    """Group duplicate anomaly signals while retaining all unique evidence."""
    anomalies = build_behavioural_anomalies()
    return build_signal_quality_report(anomalies.get("anomalies", []))


@router.get("/anomalies/quality/review-summary")
def get_anomaly_signal_review_summary(
    limit: int = Query(default=500, ge=1, le=500),
) -> dict[str, object]:
    """Summarise recorded analyst labels without claiming detection accuracy."""
    return build_signal_review_summary(limit=limit)


@router.get("/anomalies/quality/review-intelligence")
def get_review_aware_anomaly_signals() -> dict[str, object]:
    """Expose current signals with their latest exact-match analyst review context."""
    quality = build_signal_quality_report(
        build_behavioural_anomalies().get("anomalies", [])
    )
    return build_review_aware_signal_report(quality.get("signals", []))


@router.post("/anomalies/quality/reviews")
def create_anomaly_signal_review(request: AnomalySignalReviewRequest) -> dict[str, object]:
    """Append an analyst disposition without suppressing future anomaly signals."""
    try:
        return record_signal_review(
            request.entity,
            request.category,
            request.source,
            request.disposition,
            request.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/anomalies/quality/reviews")
def list_anomaly_signal_reviews(
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, object]:
    """Return recent analyst dispositions and latest decisions per exact signal."""
    return get_signal_review_history(limit=limit)


@router.get("/anomalies")
def get_network_behavioural_anomalies() -> dict[str, object]:
    """Return evidence-based anomalies from discovery and health history."""
    return build_behavioural_anomalies()


@router.get("/health/baselines")
def get_network_health_baselines(
    minimum_samples: int = Query(default=5, ge=3, le=50),
    history_limit: int = Query(default=100, ge=10, le=500),
) -> dict[str, object]:
    """Compare recent network health with a minimum historical baseline."""
    return analyse_network_baselines(
        minimum_samples=minimum_samples,
        history_limit=history_limit,
    )


@router.get("/health/behaviour-trends")
def get_network_behaviour_trends(
    history_limit: int = Query(default=100, ge=10, le=500),
    window_size: int = Query(default=5, ge=3, le=50),
    minimum_samples: int = Query(default=3, ge=2, le=50),
) -> dict[str, object]:
    """Compare recent network behaviour with the preceding observation window."""
    try:
        return analyse_network_behaviour_trends(
            history_limit=history_limit,
            window_size=window_size,
            minimum_samples=minimum_samples,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/health/degradation")
def get_network_degradation(
    history_limit: int = Query(default=100, ge=10, le=500),
    persistence_samples: int = Query(default=3, ge=2, le=10),
) -> dict[str, object]:
    """Summarise persistent latency and connectivity degradation."""
    try:
        return analyse_network_degradation(
            history_limit=history_limit,
            persistence_samples=persistence_samples,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/health/root-cause")
def get_network_root_cause(
    history_limit: int = Query(default=100, ge=10, le=500),
    persistence_samples: int = Query(default=3, ge=2, le=10),
) -> dict[str, object]:
    """Return explainable, unconfirmed root-cause hypotheses."""
    try:
        return analyse_root_causes(
            history_limit=history_limit,
            persistence_samples=persistence_samples,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/health/history")
def list_network_health_history(
    limit: int = Query(default=20, ge=1, le=100),
) -> dict[str, object]:
    """Return historical reachability and latency trends for monitored targets."""
    return get_health_check_history(limit=limit)


@router.post("/snapshots")
def create_network_snapshot() -> dict[str, object]:
    """Collect and save a timestamped snapshot of local network interfaces."""
    return save_network_snapshot(get_network_interfaces())


@router.get("/snapshots")
def list_network_snapshots(
    limit: int = Query(default=20, ge=1, le=100),
) -> dict[str, object]:
    """Return recent saved network monitoring snapshots."""
    snapshots = get_network_snapshots(limit=limit)
    return {"snapshots": snapshots, "count": len(snapshots)}



@router.get("/events")
def list_network_events() -> dict[str, object]:
    """Detect explainable changes between the two most recent snapshots."""
    return detect_network_events(get_network_snapshots(limit=2))


@router.get("/events/combined")
def list_combined_network_events() -> dict[str, object]:
    """Combine local interface changes with authorised LAN discovery changes."""
    network_events = detect_network_events(get_network_snapshots(limit=2))
    discovery_events = get_discovery_events()
    combined = [
        {"source": "local_interface", **event}
        for event in network_events.get("events", [])
    ]
    combined.extend(
        {"source": "authorised_lan_discovery", **event}
        for event in discovery_events.get("events", [])
    )
    return {
        "available": network_events.get("available", False)
        or discovery_events.get("available", False),
        "network_events": network_events,
        "discovery_events": discovery_events,
        "events": combined,
        "count": len(combined),
    }

@router.post("/dns/events")
def import_dns_query_events(request: DNSQueryImportRequest) -> dict[str, object]:
    """Store bounded DNS query metadata supplied by an authorised operator."""
    try:
        return record_dns_query_events(request.events)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/dns/cases")
def create_dns_case(request: DNSInvestigationCaseRequest) -> dict[str, object]:
    """Capture current DNS evidence and recommendations in a persistent case."""
    try:
        return create_dns_investigation_case(
            request.title,
            request.notes,
            request.limit,
            request.window_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/dns/cases")
def list_dns_cases() -> dict[str, object]:
    """List saved DNS investigation cases with their evidence snapshots."""
    return list_dns_investigation_cases()


@router.patch("/dns/cases/{case_id}")
def update_dns_case_status(
    case_id: int,
    request: DNSInvestigationCaseStatusRequest,
) -> dict[str, object]:
    """Update DNS case status after an explicit analyst decision."""
    try:
        return update_dns_investigation_case_status(case_id, request.status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/dns/cases/intelligence/trends")
def get_dns_case_intelligence_trends(
    limit: int = Query(default=100, ge=1, le=100),
) -> dict[str, object]:
    """Summarise recurring DNS patterns across saved case snapshots."""
    return analyse_dns_case_trends(limit=limit)


@router.get("/dns/cases/intelligence/priorities")
def get_dns_case_intelligence_priorities(
    limit: int = Query(default=100, ge=1, le=100),
) -> dict[str, object]:
    """Rank saved DNS cases using explainable evidence and workflow factors."""
    return prioritise_dns_investigation_cases(limit=limit)


@router.get("/dns/cases/{case_id}/report")
def get_dns_case_report(case_id: int) -> dict[str, object]:
    """Return a consolidated report for a saved DNS investigation case."""
    try:
        return build_dns_investigation_case_report(case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/dns/cases/{case_id}/recommendation-reviews")
def get_dns_case_recommendation_reviews(case_id: int) -> dict[str, object]:
    """Return analyst-recorded results for saved DNS recommendations."""
    try:
        return get_dns_recommendation_reviews(case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/dns/cases/{case_id}/recommendation-reviews")
def review_dns_case_recommendation(
    case_id: int,
    request: DNSRecommendationReviewRequest,
) -> dict[str, object]:
    """Append the manually observed result of a DNS recommendation."""
    try:
        return record_dns_recommendation_review(
            case_id,
            request.recommendation_id,
            request.outcome,
            request.notes,
            request.evidence_after,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/dns/cases/{case_id}/activity")
def get_dns_case_timeline(case_id: int) -> dict[str, object]:
    """Return the append-only activity timeline for a DNS case."""
    try:
        return get_dns_case_activity(case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/dns/cases/{case_id}/activity")
def add_dns_case_note(
    case_id: int,
    request: DNSInvestigationCaseNoteRequest,
) -> dict[str, object]:
    """Append an analyst note to a DNS investigation case."""
    try:
        return record_dns_case_activity(case_id, request.note)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/dns/investigation")
def get_dns_investigation_recommendations(
    limit: int = Query(default=500, ge=1, le=500),
    window_seconds: int = Query(default=3600, ge=60, le=86400),
) -> dict[str, object]:
    """Return evidence-linked DNS investigation guidance without executing checks."""
    try:
        return build_dns_investigation_recommendations(
            limit=limit,
            window_seconds=window_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/dns/correlation")
def get_dns_intelligence_correlation(
    limit: int = Query(default=500, ge=1, le=500),
    window_seconds: int = Query(default=3600, ge=60, le=86400),
) -> dict[str, object]:
    """Combine DNS behaviour, diagnosis, and resolver reliability evidence."""
    try:
        return correlate_dns_intelligence(
            limit=limit,
            window_seconds=window_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/dns/profile")
def get_dns_query_behaviour_profile(
    limit: int = Query(default=500, ge=1, le=500),
    window_seconds: int = Query(default=3600, ge=60, le=86400),
) -> dict[str, object]:
    """Summarise imported DNS query behaviour within a bounded time window."""
    try:
        return profile_dns_query_behaviour(
            limit=limit,
            window_seconds=window_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/dns/diagnosis")
def get_dns_failure_diagnosis(
    limit: int = Query(default=500, ge=1, le=500),
    window_seconds: int = Query(default=3600, ge=60, le=86400),
) -> dict[str, object]:
    """Classify likely DNS failure patterns from imported query metadata."""
    try:
        return diagnose_dns_failures(
            limit=limit,
            window_seconds=window_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/dns/reliability")
def get_dns_resolver_reliability(
    limit: int = Query(default=500, ge=1, le=500),
    window_seconds: int = Query(default=3600, ge=60, le=86400),
) -> dict[str, object]:
    """Compare resolver response-code reliability across adjacent time windows."""
    try:
        return analyse_dns_resolver_reliability(
            limit=limit,
            window_seconds=window_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/dns/history")
def list_dns_query_history(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, object]:
    """Return recent DNS query metadata."""
    return get_dns_query_history(limit=limit)


@router.get("/dns/intelligence")
def get_dns_threat_intelligence(
    limit: int = Query(default=500, ge=1, le=500),
) -> dict[str, object]:
    """Match DNS query history against active domain indicators."""
    return analyse_dns_intelligence(limit=limit)


@router.post("/security/threat-intelligence/import")
def import_threat_intelligence(
    request: ThreatIndicatorImportRequest,
    _: str = Depends(require_operator_role("admin")),
) -> dict[str, object]:
    """Import externally sourced indicators for local matching."""
    try:
        return import_threat_indicators(request.indicators)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security/threat-intelligence")
def list_threat_intelligence() -> dict[str, object]:
    """List active imported threat indicators."""
    return get_threat_indicators()


@router.post("/security/threat-intelligence/match-events")
def match_supplied_events_against_threat_indicators(
    request: SecurityEventAnalysisRequest,
) -> dict[str, object]:
    """Match supplied security log IPs against locally stored threat indicators."""
    try:
        return match_threat_indicators_against_events(request.events)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security/threat-intelligence/matches")
def get_threat_intelligence_matches() -> dict[str, object]:
    """Match active IP indicators against the latest authorised LAN scan."""
    return match_threat_indicators()


@router.post("/security/event-intelligence")
def analyse_supplied_security_events(
    request: SecurityEventAnalysisRequest,
) -> dict[str, object]:
    """Analyse supplied security events without probing or retaining them."""
    try:
        return analyse_security_events(request.events)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/security/behaviour-intelligence")
def get_network_behaviour_intelligence(
    request: NetworkBehaviourRequest,
) -> dict[str, object]:
    """Combine supplied security events with local DNS and historical anomaly evidence."""
    try:
        return build_network_behaviour_intelligence(
            request.events,
            trusted_sources=request.trusted_sources,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/security/event-correlation")
def correlate_supplied_security_events(
    request: SecurityEventAnalysisRequest,
) -> dict[str, object]:
    """Correlate supplied security events with recent DNS metadata without retaining them."""
    try:
        return correlate_security_events_with_dns(request.events)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc








@router.post("/security/cross-layer-cases")
def create_saved_cross_layer_case(
    request: CrossLayerCaseRequest,
) -> dict[str, object]:
    """Capture a cross-layer investigation snapshot as a persistent case."""
    try:
        snapshot = build_cross_layer_investigation(request.events)
        return create_cross_layer_case(request.title, snapshot, request.notes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security/cross-layer-cases")
def list_saved_cross_layer_cases() -> dict[str, object]:
    """List recent cross-layer investigation cases."""
    return list_cross_layer_cases()


@router.get("/security/cross-layer-cases/{case_id}/provenance")
def get_saved_cross_layer_case_provenance(case_id: int) -> dict[str, object]:
    """Verify the saved snapshot against its original local provenance manifest."""
    try:
        return verify_cross_layer_case_provenance(case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/security/cross-layer-cases/{case_id}/report")
def get_saved_cross_layer_case_report(case_id: int) -> dict[str, object]:
    """Return the original cross-layer evidence snapshot for a saved case."""
    try:
        return get_cross_layer_case_report(case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch("/security/cross-layer-cases/{case_id}")
def update_saved_cross_layer_case(
    case_id: int,
    request: CrossLayerCaseStatusRequest,
) -> dict[str, object]:
    """Update the explicit workflow status of a cross-layer case."""
    try:
        return update_cross_layer_case_status(case_id, request.status)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security/cross-layer-cases/{case_id}/activity")
def get_saved_cross_layer_case_activity(case_id: int) -> dict[str, object]:
    """Read the append-only activity timeline for a cross-layer case."""
    try:
        return get_cross_layer_case_activity(case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/security/cross-layer-cases/{case_id}/activity")
def add_saved_cross_layer_case_activity(
    case_id: int,
    request: CrossLayerCaseNoteRequest,
) -> dict[str, object]:
    """Append an analyst note to a cross-layer case timeline."""
    try:
        return record_cross_layer_case_activity(case_id, request.note)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc








@router.get("/security/cross-layer-cases/intelligence/activity-trends")
def get_cross_layer_case_activity_trends(
    limit: int = Query(default=100, ge=2, le=100),
) -> dict[str, object]:
    """Compare source/signal rates across older and newer saved case groups."""
    try:
        return analyse_cross_layer_case_activity_trends(limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security/cross-layer-cases/intelligence/evidence-quality")
def get_cross_layer_evidence_quality(
    limit: int = Query(default=100, ge=1, le=100),
) -> dict[str, object]:
    """Describe saved-case evidence coverage and cross-source agreement."""
    try:
        return assess_cross_layer_evidence_quality(limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security/cross-layer-cases/intelligence/dashboard")
def get_cross_layer_dashboard_summary(
    limit: int = Query(default=100, ge=1, le=100),
) -> dict[str, object]:
    """Return a privacy-conscious overview of cross-layer case intelligence."""
    try:
        return build_cross_layer_dashboard_summary(limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

@router.get("/security/cross-layer-cases/intelligence/priorities")
def get_cross_layer_case_priorities(
    limit: int = Query(default=100, ge=1, le=100),
) -> dict[str, object]:
    """Rank saved cross-layer cases using transparent triage heuristics."""
    try:
        return prioritise_cross_layer_cases(limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc



@router.get("/security/cross-layer-cases/intelligence/trends")
def get_cross_layer_case_trends(
    limit: int = Query(default=100, ge=1, le=100),
) -> dict[str, object]:
    """Summarise recurring source/signal patterns across saved cross-layer cases."""
    try:
        return analyse_cross_layer_case_trends(limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc




@router.get("/security/cross-layer-cases/intelligence/recommendation-outcomes")
def get_cross_layer_recommendation_outcomes(
    limit: int = Query(default=100, ge=1, le=100),
) -> dict[str, object]:
    """Summarise latest analyst outcomes by recommendation category."""
    try:
        return analyse_cross_layer_recommendation_outcomes(limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

@router.get("/security/cross-layer-cases/{case_id}/consolidated-report")
def get_consolidated_cross_layer_case_report(case_id: int) -> dict[str, object]:
    """Return evidence, recommendations, analyst verification, and case activity."""
    try:
        return build_cross_layer_case_report(case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/security/cross-layer-cases/{case_id}/recommendation-reviews")
def get_saved_cross_layer_recommendation_reviews(case_id: int) -> dict[str, object]:
    """Return analyst verification history for a saved cross-layer case."""
    try:
        return get_cross_layer_recommendation_reviews(case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/security/cross-layer-cases/{case_id}/recommendation-reviews")
def add_saved_cross_layer_recommendation_review(
    case_id: int,
    request: CrossLayerRecommendationReviewRequest,
) -> dict[str, object]:
    """Record a manual result and optional after-check evidence."""
    try:
        return record_cross_layer_recommendation_review(
            case_id,
            request.recommendation_id,
            request.outcome,
            request.notes,
            request.evidence_after,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/security/cross-layer-investigation/recommendations")
def get_cross_layer_investigation_recommendations(
    request: CrossLayerInvestigationRequest,
) -> dict[str, object]:
    """Generate manual verification guidance from a fresh cross-layer assessment."""
    try:
        investigation = build_cross_layer_investigation(request.events)
        return build_cross_layer_recommendations(investigation)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security/cross-layer-cases/{case_id}/recommendations")
def get_saved_cross_layer_case_recommendations(case_id: int) -> dict[str, object]:
    """Generate guidance from the original evidence snapshot saved in a case."""
    try:
        report = get_cross_layer_case_report(case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return build_cross_layer_recommendations(report["snapshot"])


@router.post("/security/cross-layer-investigation")
def create_cross_layer_investigation(
    request: CrossLayerInvestigationRequest,
) -> dict[str, object]:
    """Join saved network evidence with optional supplied security-event metadata."""
    try:
        return build_cross_layer_investigation(request.events)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security/exposure-intelligence")
def get_service_exposure_intelligence() -> dict[str, object]:
    """Review newly responding common remote-access and file-service ports."""
    return build_service_exposure_intelligence()


@router.get("/security/assessment")
def get_network_security_assessment() -> dict[str, object]:
    """Assess the latest same-subnet discovery changes for human security review."""
    discovery_events = get_discovery_events()
    if not discovery_events.get("available", False):
        return {
            "available": False,
            "message": discovery_events.get("message", "Two comparable scans are required."),
            "assessment": assess_network_events([]),
        }
    return {
        "available": True,
        "from_scan_id": discovery_events["from_scan_id"],
        "to_scan_id": discovery_events["to_scan_id"],
        "subnet": discovery_events["subnet"],
        "assessment": assess_network_events(discovery_events["events"]),
    }

@router.get("/topology/intelligence")
def get_topology_intelligence() -> dict[str, object]:
    """Return current and historical logical topology evidence."""
    return build_topology_intelligence()


@router.get("/topology")
def get_network_topology() -> dict[str, object]:
    """Return the logical topology view for the latest authorised LAN scan."""
    return get_latest_network_topology()


@router.get("/security/device-roles")
def get_network_device_roles() -> dict[str, object]:
    """Return tentative host roles inferred from latest authorised LAN scan."""
    return get_latest_device_roles()


@router.get("/security/service-profiles")
def get_network_service_profiles() -> dict[str, object]:
    """Return heuristic service profiles from the latest authorised LAN scan."""
    return get_latest_service_profiles()


@router.get("/traffic")
def compare_network_traffic() -> dict[str, object]:
    """Compare traffic counters between the two most recent snapshots."""
    return compare_network_snapshots(get_network_snapshots(limit=2))


@router.get("/traffic/intelligence")
def get_network_traffic_intelligence(
    utilisation_warning_percent: float = Query(default=80, ge=1, le=100),
) -> dict[str, object]:
    """Analyse historical interface throughput and counter-based review signals."""
    try:
        return analyse_traffic_intelligence(
            get_network_snapshots(limit=2),
            utilisation_warning_percent=utilisation_warning_percent,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/traffic/behaviour")
def get_traffic_behaviour(
    minimum_samples: int = Query(default=3, ge=2, le=20),
) -> dict[str, object]:
    """Compare latest interface traffic with earlier per-interface baselines."""
    try:
        return analyse_traffic_behaviour(
            get_network_snapshots(limit=minimum_samples + 2),
            minimum_samples=minimum_samples,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/security/investigation-assistant")
def get_investigation_assistant(
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, object]:
    """Return unified analyst guidance without executing checks or changing cases."""
    return build_investigation_assistant(limit=limit)


@router.post("/infrastructure/intelligence/history")
def save_infrastructure_assessment_history(
    domain: str = Query(default="example.com", min_length=1, max_length=253),
) -> dict[str, object]:
    """Run and explicitly save a compact local gateway/DNS assessment snapshot."""
    try:
        report = build_infrastructure_intelligence(domain=domain)
        return record_infrastructure_assessment(report)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/infrastructure/intelligence/history")
def list_infrastructure_assessment_history(
    limit: int = Query(default=20, ge=1, le=100),
) -> dict[str, object]:
    """Return saved gateway/DNS snapshots and changes between consecutive assessments."""
    return get_infrastructure_assessment_history(limit=limit)


@router.get("/infrastructure/intelligence")
def get_infrastructure_intelligence(
    domain: str = Query(default="example.com", min_length=1, max_length=253),
    history_limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, object]:
    """Return bounded, read-only gateway and infrastructure health intelligence."""
    return build_infrastructure_intelligence(domain=domain, history_limit=history_limit)


@router.get("/security/incidents")
def get_network_incident_intelligence(
    limit: int = Query(default=100, ge=1, le=200),
) -> dict[str, object]:
    """Return a unified, read-only timeline of persisted and current evidence."""
    return build_incident_intelligence(limit=limit)


@router.get("/security/investigation-report")
def get_network_investigation_report() -> dict[str, object]:
    """Return a consolidated evidence-based report for the latest LAN scan."""
    return build_investigation_report()


@router.post("/security/cases")
def create_network_investigation_case(
    request: InvestigationCaseRequest,
) -> dict[str, object]:
    """Save the current report as a persistent investigation case."""
    try:
        return create_investigation_case(request.title, request.notes)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/security/cases")
def list_network_investigation_cases() -> dict[str, object]:
    """List saved investigation cases and their captured evidence."""
    return list_investigation_cases()


@router.get("/security/cases/{case_id}/activity")
def get_network_investigation_case_activity(case_id: int) -> dict[str, object]:
    """Return the append-only activity history for a case."""
    try:
        return get_case_activity(case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/security/cases/{case_id}/activity")
def add_network_investigation_case_note(
    case_id: int, request: InvestigationCaseNoteRequest
) -> dict[str, object]:
    """Append an analyst note without changing the evidence snapshot."""
    try:
        return record_case_activity(case_id, "analyst_note", request.note)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch("/security/cases/{case_id}")
def change_network_investigation_case_status(
    case_id: int,
    request: InvestigationCaseStatusRequest,
) -> dict[str, object]:
    """Update a case status after an explicit user decision."""
    try:
        updated = update_investigation_case_status(case_id, request.status)
        record_case_activity(
            case_id,
            "status_changed",
            f"Case status set to {request.status} by an explicit analyst action.",
        )
        return updated
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
