"""Tests for read-only network information endpoints."""

from fastapi.testclient import TestClient

from app.api import network
from app.main import app

client = TestClient(app)


def test_network_interfaces_endpoint(monkeypatch) -> None:
    expected = [
        {
            "name": "Ethernet",
            "is_up": True,
            "addresses": [
                {
                    "family": "IPv4",
                    "address": "192.168.1.10",
                    "netmask": "255.255.255.0",
                    "broadcast": "192.168.1.255",
                }
            ],
        }
    ]
    monkeypatch.setattr(network, "get_network_interfaces", lambda: expected)

    response = client.get("/api/v1/network/interfaces")

    assert response.status_code == 200
    assert response.json() == {"interfaces": expected}

def test_network_events_endpoint(monkeypatch) -> None:
    expected = {
        "available": True,
        "from_snapshot_id": 1,
        "to_snapshot_id": 2,
        "events": [],
        "count": 0,
    }
    monkeypatch.setattr(network, "get_network_snapshots", lambda limit: [
        {"id": 2, "timestamp": "now", "interfaces": []},
        {"id": 1, "timestamp": "before", "interfaces": []},
    ])
    monkeypatch.setattr(network, "detect_network_events", lambda snapshots: expected)

    response = client.get("/api/v1/network/events")

    assert response.status_code == 200
    assert response.json() == expected

def test_network_inventory_endpoint(monkeypatch) -> None:
    interfaces = [
        {
            "name": "Ethernet",
            "mac_address": "00:11:22:33:44:55",
            "is_up": True,
            "speed_mbps": 1000,
            "addresses": [
                {"family": "IPv4", "address": "192.168.1.10"},
                {"family": "IPv6", "address": "fe80::1"},
            ],
        }
    ]
    monkeypatch.setattr(network, "get_network_interfaces", lambda: interfaces)

    response = client.get("/api/v1/network/inventory")

    assert response.status_code == 200
    assert response.json() == {
        "devices": [
            {
                "identity": "00:11:22:33:44:55",
                "interface": "Ethernet",
                "mac_address": "00:11:22:33:44:55",
                "ip_addresses": ["192.168.1.10", "fe80::1"],
                "status": "up",
                "speed_mbps": 1000,
            }
        ],
        "count": 1,
    }

def test_inventory_scan_endpoint(monkeypatch) -> None:
    interfaces = [{"name": "Ethernet", "mac_address": "00:11:22:33:44:55"}]
    expected = {"scan_id": 3, "timestamp": "2027-01-01T00:00:00+00:00", "count": 1}
    monkeypatch.setattr(network, "get_network_interfaces", lambda: interfaces)
    monkeypatch.setattr(
        network,
        "record_inventory_observation",
        lambda observed: expected,
    )

    response = client.post("/api/v1/network/inventory/scan")

    assert response.status_code == 200
    assert response.json() == expected


def test_inventory_history_endpoint(monkeypatch) -> None:
    expected = {"latest_scan_id": 3, "devices": [], "count": 0}
    monkeypatch.setattr(network, "get_inventory_history", lambda: expected)

    response = client.get("/api/v1/network/inventory/history")

    assert response.status_code == 200
    assert response.json() == expected



def test_discovery_endpoint_records_completed_scan(monkeypatch) -> None:
    discovered = {
        "subnet": "192.168.1.0/24",
        "method": "bounded_tcp_connect",
        "ports_checked": [80],
        "hosts_checked": 254,
        "count": 1,
        "hosts": [{"ip_address": "192.168.1.10", "open_ports": [80], "evidence": "TCP accepted"}],
        "limitations": [],
    }
    saved = {"scan_id": 7, "timestamp": "2027-01-01T00:00:00+00:00", "count": 1}
    monkeypatch.setattr(network, "discover_private_network", lambda *args, **kwargs: discovered)
    monkeypatch.setattr(network, "record_discovery_observation", lambda result: saved)

    response = client.post(
        "/api/v1/network/discovery",
        json={"subnet": "192.168.1.0/24", "authorised": True, "ports": [80]},
    )

    assert response.status_code == 200
    assert response.json()["history"] == saved
    assert response.json()["hosts"] == discovered["hosts"]


def test_discovery_history_endpoint(monkeypatch) -> None:
    expected = {"latest_scan_id": 7, "scans": [], "hosts": [], "count": 0}
    monkeypatch.setattr(network, "get_discovery_history", lambda: expected)

    response = client.get("/api/v1/network/discovery/history")

    assert response.status_code == 200
    assert response.json() == expected


def test_combined_events_endpoint_includes_both_sources(monkeypatch) -> None:
    network_events = {"available": True, "events": [{"type": "interface_added"}], "count": 1}
    discovery_events = {"available": True, "events": [{"type": "host_newly_observed"}], "count": 1}
    monkeypatch.setattr(network, "get_network_snapshots", lambda limit: [])
    monkeypatch.setattr(network, "detect_network_events", lambda snapshots: network_events)
    monkeypatch.setattr(network, "get_discovery_events", lambda: discovery_events)

    response = client.get("/api/v1/network/events/combined")

    assert response.status_code == 200
    assert response.json()["count"] == 2
    assert {item["source"] for item in response.json()["events"]} == {
        "local_interface", "authorised_lan_discovery"
    }

def test_security_assessment_endpoint_returns_guidance(monkeypatch) -> None:
    events = {
        "available": True,
        "from_scan_id": 1,
        "to_scan_id": 2,
        "subnet": "192.168.1.0/24",
        "events": [{"type": "host_ports_changed", "ip_address": "192.168.1.5",
                    "added_ports": [3389], "no_longer_responding_ports": []}],
        "count": 1,
    }
    monkeypatch.setattr(network, "get_discovery_events", lambda: events)

    response = client.get("/api/v1/network/security/assessment")

    assert response.status_code == 200
    assert response.json()["assessment"]["attack_confirmed"] is False
    assert response.json()["assessment"]["findings"][0]["risk_level"] == "review"

def test_service_profiles_endpoint_returns_latest_scan_profiles(monkeypatch) -> None:
    expected = {
        "available": True,
        "scan_id": 4,
        "subnet": "192.168.1.0/24",
        "profiles": [
            {
                "ip_address": "192.168.1.10",
                "observed_ports": [443],
                "possible_services": [
                    {
                        "port": 443,
                        "protocol": "TCP",
                        "possible_service": "HTTPS",
                        "category": "web",
                        "review_level": "informational",
                        "confidence": "low",
                    }
                ],
                "unclassified_ports": [],
                "classification_scope": "TCP port-based heuristic only",
            }
        ],
        "count": 1,
        "limitations": [],
    }
    monkeypatch.setattr(network, "get_latest_service_profiles", lambda: expected)

    response = client.get("/api/v1/network/security/service-profiles")

    assert response.status_code == 200
    assert response.json() == expected


def test_network_topology_endpoint_returns_latest_scan_graph(monkeypatch) -> None:
    expected = {
        "available": True,
        "scan_id": 2,
        "subnet": "192.168.1.0/24",
        "hosts_checked": 254,
        "nodes": [{"id": "subnet:192.168.1.0/24", "type": "subnet", "label": "192.168.1.0/24"}],
        "edges": [],
        "count": 0,
        "limitations": [],
    }
    monkeypatch.setattr(network, "get_latest_network_topology", lambda: expected)

    response = client.get("/api/v1/network/topology")

    assert response.status_code == 200
    assert response.json() == expected


def test_signal_review_summary_endpoint(monkeypatch) -> None:
    expected = {
        "review_count": 2,
        "unique_signal_count": 1,
        "disposition_counts": {"expected_activity": 1, "needs_investigation": 1},
        "category_summary": [
            {
                "category": "new_host",
                "review_count": 2,
                "dispositions": {"expected_activity": 1, "needs_investigation": 1},
            }
        ],
        "most_recent_review": "2027-01-02T10:00:00+00:00",
        "method": "Descriptive test summary.",
        "limitations": ["Synthetic test data only."],
    }
    received_limits = []
    monkeypatch.setattr(
        network,
        "build_signal_review_summary",
        lambda limit: received_limits.append(limit) or expected,
    )

    response = client.get("/api/v1/network/anomalies/quality/review-summary?limit=25")

    assert response.status_code == 200
    assert response.json() == expected
    assert received_limits == [25]


def test_signal_review_summary_endpoint_rejects_out_of_range_limit() -> None:
    for limit in (0, 501):
        response = client.get(
            f"/api/v1/network/anomalies/quality/review-summary?limit={limit}"
        )
        assert response.status_code == 422



def test_signal_review_endpoint_trims_valid_text_and_optional_notes(monkeypatch) -> None:
    captured = {}

    def record(entity, category, source, disposition, notes):
        captured.update(
            entity=entity, category=category, source=source,
            disposition=disposition, notes=notes,
        )
        return {"id": 1, **captured}

    monkeypatch.setattr(network, "record_signal_review", record)
    response = client.post(
        "/api/v1/network/anomalies/quality/reviews",
        json={
            "entity": "  192.0.2.20  ",
            "category": "  new_host ",
            "source": " authorised_discovery ",
            "disposition": " expected_activity ",
            "notes": "   ",
        },
    )

    assert response.status_code == 200
    assert captured == {
        "entity": "192.0.2.20",
        "category": "new_host",
        "source": "authorised_discovery",
        "disposition": "expected_activity",
        "notes": "",
    }


def test_signal_review_endpoint_rejects_blank_or_invalid_fields() -> None:
    valid = {
        "entity": "192.0.2.20",
        "category": "new_host",
        "source": "authorised_discovery",
        "disposition": "expected_activity",
        "notes": "",
    }
    invalid_payloads = []
    for field in ("entity", "category", "source"):
        invalid_payloads.append({**valid, field: "   "})
    invalid_payloads.extend([
        {**valid, "disposition": "ignore"},
        {**valid, "entity": "x" * 201},
        {**valid, "notes": "x" * 2001},
        {**valid, "source": 123},
        {**valid, "notes": None},
    ])

    for payload in invalid_payloads:
        response = client.post(
            "/api/v1/network/anomalies/quality/reviews",
            json=payload,
        )
        assert response.status_code == 422



def test_infrastructure_history_endpoints(monkeypatch):
    report = {"gateway_configuration": {"default_gateway": "192.0.2.1"}}
    saved = {"id": 1, "changes": [], "change_count": 0}
    history = {"available": True, "assessments": [saved], "count": 1}
    monkeypatch.setattr(network, "build_infrastructure_intelligence", lambda domain: report)
    monkeypatch.setattr(network, "record_infrastructure_assessment", lambda value: saved)
    monkeypatch.setattr(network, "get_infrastructure_assessment_history", lambda limit: history)

    response = client.post("/api/v1/network/infrastructure/intelligence/history")
    assert response.status_code == 200
    assert response.json() == saved

    response = client.get("/api/v1/network/infrastructure/intelligence/history?limit=5")
    assert response.status_code == 200
    assert response.json() == history


def test_infrastructure_history_rejects_invalid_limit():
    response = client.get("/api/v1/network/infrastructure/intelligence/history?limit=0")
    assert response.status_code == 422



def test_dns_resolver_reliability_endpoint(monkeypatch):
    expected = {
        "events_analysed": 6,
        "window_seconds": 600,
        "resolvers": [],
        "findings": [],
        "finding_count": 0,
        "attack_confirmed": False,
    }
    monkeypatch.setattr(
        network,
        "analyse_dns_resolver_reliability",
        lambda limit, window_seconds: expected,
    )
    response = client.get("/api/v1/network/dns/reliability?limit=100&window_seconds=600")
    assert response.status_code == 200
    assert response.json() == expected


def test_dns_resolver_reliability_rejects_invalid_window():
    response = client.get("/api/v1/network/dns/reliability?window_seconds=30")
    assert response.status_code == 422



def test_dns_failure_diagnosis_endpoint(monkeypatch):
    expected = {
        "events_analysed": 8,
        "diagnosis": "likely_resolver_specific",
        "resolver_summaries": [],
        "domain_summaries": [],
        "findings": [],
        "finding_count": 0,
        "root_cause_confirmed": False,
    }
    monkeypatch.setattr(network, "diagnose_dns_failures", lambda limit, window_seconds: expected)
    response = client.get("/api/v1/network/dns/diagnosis?limit=100&window_seconds=600")
    assert response.status_code == 200
    assert response.json() == expected


def test_dns_failure_diagnosis_rejects_invalid_window():
    response = client.get("/api/v1/network/dns/diagnosis?window_seconds=30")
    assert response.status_code == 422


def test_dns_query_behaviour_profile_endpoint(monkeypatch):
    expected = {
        "events_analysed": 12,
        "unique_domains": 3,
        "unique_resolvers": 2,
        "query_types": [],
        "response_codes": [],
        "top_domains": [],
        "resolver_activity": [],
        "source_activity": [],
        "nxdomain_domains": [],
    }
    monkeypatch.setattr(
        network,
        "profile_dns_query_behaviour",
        lambda limit, window_seconds: expected,
    )
    response = client.get("/api/v1/network/dns/profile?limit=100&window_seconds=600")
    assert response.status_code == 200
    assert response.json() == expected


def test_dns_query_behaviour_profile_rejects_invalid_window():
    response = client.get("/api/v1/network/dns/profile?window_seconds=30")
    assert response.status_code == 422


def test_dns_intelligence_correlation_endpoint(monkeypatch):
    expected = {
        "events_analysed": 24,
        "assessment": "multiple_dns_signals_support_resolver_review",
        "corroborated_findings": [],
        "corroborated_finding_count": 0,
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
    monkeypatch.setattr(
        network,
        "correlate_dns_intelligence",
        lambda limit, window_seconds: expected,
    )
    response = client.get("/api/v1/network/dns/correlation?limit=100&window_seconds=600")
    assert response.status_code == 200
    assert response.json() == expected


def test_dns_intelligence_correlation_rejects_invalid_window():
    response = client.get("/api/v1/network/dns/correlation?window_seconds=30")
    assert response.status_code == 422


def test_dns_investigation_endpoint(monkeypatch):
    expected = {
        "available": True,
        "assessment": "dns_pattern_requires_review",
        "recommendation_count": 1,
        "recommendations": [],
        "execution_mode": "guidance_only",
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
    monkeypatch.setattr(
        network,
        "build_dns_investigation_recommendations",
        lambda limit, window_seconds: expected,
    )
    response = client.get(
        "/api/v1/network/dns/investigation?limit=100&window_seconds=600"
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_dns_investigation_rejects_invalid_window():
    response = client.get("/api/v1/network/dns/investigation?window_seconds=30")
    assert response.status_code == 422


def test_dns_case_management_endpoints(monkeypatch):
    created = {"id": 7, "title": "DNS review", "status": "open"}
    listed = {"cases": [created], "count": 1}
    activity = {"case_id": 7, "count": 1, "activities": []}
    monkeypatch.setattr(network, "create_dns_investigation_case", lambda *args: created)
    monkeypatch.setattr(network, "list_dns_investigation_cases", lambda: listed)
    monkeypatch.setattr(
        network,
        "update_dns_investigation_case_status",
        lambda case_id, status: {"id": case_id, "status": status},
    )
    monkeypatch.setattr(network, "get_dns_case_activity", lambda case_id: activity)
    monkeypatch.setattr(
        network,
        "record_dns_case_activity",
        lambda case_id, detail: {"case_id": case_id, "detail": detail},
    )

    response = client.post(
        "/api/v1/network/dns/cases",
        json={"title": "DNS review", "notes": "Check resolver logs"},
    )
    assert response.status_code == 200
    assert response.json() == created
    assert client.get("/api/v1/network/dns/cases").json() == listed
    assert client.patch(
        "/api/v1/network/dns/cases/7", json={"status": "acknowledged"}
    ).json() == {"id": 7, "status": "acknowledged"}
    assert client.get("/api/v1/network/dns/cases/7/activity").json() == activity
    assert client.post(
        "/api/v1/network/dns/cases/7/activity",
        json={"note": "Compared resolver logs"},
    ).json() == {"case_id": 7, "detail": "Compared resolver logs"}


def test_dns_case_creation_rejects_invalid_bounds():
    response = client.post(
        "/api/v1/network/dns/cases",
        json={"title": "DNS review", "window_seconds": 30},
    )
    assert response.status_code == 422


def test_dns_recommendation_review_endpoints(monkeypatch):
    review = {
        "id": 1,
        "case_id": 7,
        "recommendation_id": "dns-observation-review-1",
        "outcome": "issue_resolved",
    }
    history = {"case_id": 7, "count": 1, "reviews": [review]}
    monkeypatch.setattr(
        network, "record_dns_recommendation_review", lambda *args: review
    )
    monkeypatch.setattr(
        network, "get_dns_recommendation_reviews", lambda case_id: history
    )

    response = client.post(
        "/api/v1/network/dns/cases/7/recommendation-reviews",
        json={
            "recommendation_id": "dns-observation-review-1",
            "outcome": "issue_resolved",
            "notes": "Approved checks completed.",
            "evidence_after": [{"source": "synthetic_test"}],
        },
    )
    assert response.status_code == 200
    assert response.json() == review
    assert client.get(
        "/api/v1/network/dns/cases/7/recommendation-reviews"
    ).json() == history


def test_dns_recommendation_review_rejects_invalid_payload():
    response = client.post(
        "/api/v1/network/dns/cases/7/recommendation-reviews",
        json={
            "recommendation_id": " ",
            "outcome": "issue_resolved",
            "notes": "",
        },
    )
    assert response.status_code == 422


def test_dns_case_report_endpoint(monkeypatch):
    expected = {
        "available": True,
        "report_type": "dns_investigation_case",
        "case": {"id": 7, "status": "resolved"},
        "limitations": [],
    }
    monkeypatch.setattr(
        network, "build_dns_investigation_case_report", lambda case_id: expected
    )
    response = client.get("/api/v1/network/dns/cases/7/report")
    assert response.status_code == 200
    assert response.json() == expected


def test_dns_case_report_endpoint_returns_not_found(monkeypatch):
    def missing(case_id):
        raise LookupError("DNS investigation case was not found.")

    monkeypatch.setattr(network, "build_dns_investigation_case_report", missing)
    response = client.get("/api/v1/network/dns/cases/999/report")
    assert response.status_code == 404


def test_dns_case_intelligence_trends_endpoint(monkeypatch):
    expected = {
        "available": True,
        "cases_analysed": 2,
        "recurring_pattern_count": 1,
        "recurring_patterns": [{"pattern": "resolver_specific_failure_pattern"}],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
    monkeypatch.setattr(network, "analyse_dns_case_trends", lambda limit: expected)
    response = client.get("/api/v1/network/dns/cases/intelligence/trends?limit=25")
    assert response.status_code == 200
    assert response.json() == expected


def test_dns_case_intelligence_trends_rejects_invalid_limit():
    response = client.get("/api/v1/network/dns/cases/intelligence/trends?limit=101")
    assert response.status_code == 422



def test_dns_case_intelligence_priorities_endpoint(monkeypatch):
    expected = {
        "available": True,
        "cases_analysed": 2,
        "prioritised_case_count": 2,
        "prioritised_cases": [{"case_id": 7, "priority": "high"}],
        "root_cause_confirmed": False,
        "attack_confirmed": False,
    }
    monkeypatch.setattr(
        network, "prioritise_dns_investigation_cases", lambda limit: expected
    )
    response = client.get(
        "/api/v1/network/dns/cases/intelligence/priorities?limit=25"
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_dns_case_intelligence_priorities_rejects_invalid_limit():
    response = client.get(
        "/api/v1/network/dns/cases/intelligence/priorities?limit=101"
    )
    assert response.status_code == 422



def test_cross_layer_investigation_endpoint(monkeypatch):
    expected = {
        "available": True,
        "correlation_count": 1,
        "correlations": [{"entity": "198.51.100.20"}],
        "attack_confirmed": False,
    }
    monkeypatch.setattr(
        network, "build_cross_layer_investigation", lambda events: expected
    )
    response = client.post(
        "/api/v1/network/security/cross-layer-investigation",
        json={"events": []},
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_cross_layer_investigation_rejects_oversized_event_batch():
    response = client.post(
        "/api/v1/network/security/cross-layer-investigation",
        json={"events": [{}] * 501},
    )
    assert response.status_code == 422



def test_cross_layer_case_management_endpoints(monkeypatch):
    snapshot = {"available": True, "evidence_count": 3, "correlation_count": 1}
    created = {"id": 9, "title": "Synthetic case", "status": "open"}
    listed = {"cases": [created], "count": 1}
    report = {"available": True, "case": created, "snapshot": snapshot}
    activity = {"case_id": 9, "count": 1, "activities": []}
    monkeypatch.setattr(network, "build_cross_layer_investigation", lambda events: snapshot)
    monkeypatch.setattr(network, "create_cross_layer_case", lambda *args: created)
    monkeypatch.setattr(network, "list_cross_layer_cases", lambda: listed)
    monkeypatch.setattr(network, "get_cross_layer_case_report", lambda case_id: report)
    monkeypatch.setattr(
        network, "update_cross_layer_case_status",
        lambda case_id, status: {"id": case_id, "status": status},
    )
    monkeypatch.setattr(network, "get_cross_layer_case_activity", lambda case_id: activity)
    monkeypatch.setattr(
        network, "record_cross_layer_case_activity",
        lambda case_id, detail: {"case_id": case_id, "detail": detail},
    )
    response = client.post(
        "/api/v1/network/security/cross-layer-cases",
        json={"title": "Synthetic case", "notes": "", "events": []},
    )
    assert response.status_code == 200
    assert response.json() == created
    assert client.get("/api/v1/network/security/cross-layer-cases").json() == listed
    assert client.get(
        "/api/v1/network/security/cross-layer-cases/9/report"
    ).json() == report
    assert client.patch(
        "/api/v1/network/security/cross-layer-cases/9",
        json={"status": "acknowledged"},
    ).json() == {"id": 9, "status": "acknowledged"}
    assert client.get(
        "/api/v1/network/security/cross-layer-cases/9/activity"
    ).json() == activity
    assert client.post(
        "/api/v1/network/security/cross-layer-cases/9/activity",
        json={"note": "Reviewed synthetic evidence."},
    ).json() == {"case_id": 9, "detail": "Reviewed synthetic evidence."}


def test_cross_layer_case_endpoints_validate_bounds():
    response = client.post(
        "/api/v1/network/security/cross-layer-cases",
        json={"title": "x" * 121, "events": []},
    )
    assert response.status_code == 422
    response = client.patch(
        "/api/v1/network/security/cross-layer-cases/9",
        json={"status": "invalid"},
    )
    assert response.status_code == 400



def test_cross_layer_recommendation_endpoints(monkeypatch):
    investigation = {
        "available": True,
        "evidence_count": 2,
        "correlation_count": 1,
        "source_counts": {"dns_answer": 1, "health_alert": 1},
        "correlations": [{
            "entity": "198.51.100.20",
            "severity": "warning",
            "sources": ["dns_answer", "health_alert"],
            "evidence_count": 2,
        }],
    }
    expected = {
        "available": True,
        "recommendation_count": 1,
        "assessment": "correlated_evidence_requires_review",
        "recommendations": [],
        "attack_confirmed": False,
    }
    report = {"snapshot": investigation}
    monkeypatch.setattr(network, "build_cross_layer_investigation", lambda events: investigation)
    monkeypatch.setattr(network, "build_cross_layer_recommendations", lambda value: expected)
    monkeypatch.setattr(network, "get_cross_layer_case_report", lambda case_id: report)

    response = client.post(
        "/api/v1/network/security/cross-layer-investigation/recommendations",
        json={"events": []},
    )
    assert response.status_code == 200
    assert response.json() == expected
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/9/recommendations"
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_cross_layer_case_recommendations_returns_not_found(monkeypatch):
    def missing(case_id):
        raise LookupError("Cross-layer investigation case was not found.")

    monkeypatch.setattr(network, "get_cross_layer_case_report", missing)
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/999/recommendations"
    )
    assert response.status_code == 404



def test_cross_layer_recommendation_review_endpoints(monkeypatch):
    expected = {
        "case_id": 9,
        "count": 1,
        "reviews": [{"recommendation_id": "cross-layer-review-1", "outcome": "no_issue_found"}],
    }
    recorded = {
        "case_id": 9,
        "recommendation_id": "cross-layer-review-1",
        "outcome": "no_issue_found",
    }
    monkeypatch.setattr(network, "get_cross_layer_recommendation_reviews", lambda case_id: expected)
    monkeypatch.setattr(
        network, "record_cross_layer_recommendation_review",
        lambda *args: recorded,
    )
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/9/recommendation-reviews"
    )
    assert response.status_code == 200
    assert response.json() == expected
    response = client.post(
        "/api/v1/network/security/cross-layer-cases/9/recommendation-reviews",
        json={
            "recommendation_id": "cross-layer-review-1",
            "outcome": "no_issue_found",
            "notes": "Synthetic validation complete.",
            "evidence_after": [{"source": "synthetic-check"}],
        },
    )
    assert response.status_code == 200
    assert response.json() == recorded


def test_cross_layer_recommendation_review_endpoint_validates_payload():
    response = client.post(
        "/api/v1/network/security/cross-layer-cases/9/recommendation-reviews",
        json={
            "recommendation_id": "cross-layer-review-1",
            "outcome": "no_issue_found",
            "evidence_after": [{}] * 51,
        },
    )
    assert response.status_code == 422


def test_cross_layer_consolidated_report_endpoint(monkeypatch):
    expected = {
        "available": True,
        "report_type": "cross_layer_investigation_case",
        "recommendation_summary": {"total": 1, "verified_complete": 1},
        "attack_confirmed": False,
    }
    monkeypatch.setattr(network, "build_cross_layer_case_report", lambda case_id: expected)
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/9/consolidated-report"
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_cross_layer_consolidated_report_returns_not_found(monkeypatch):
    def missing(case_id):
        raise LookupError("Cross-layer investigation case was not found.")

    monkeypatch.setattr(network, "build_cross_layer_case_report", missing)
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/999/consolidated-report"
    )
    assert response.status_code == 404


def test_cross_layer_case_priorities_endpoint(monkeypatch):
    expected = {
        "available": True,
        "cases_analysed": 1,
        "prioritised_case_count": 1,
        "prioritised_cases": [{"case_id": 7, "priority": "medium"}],
    }
    monkeypatch.setattr(network, "prioritise_cross_layer_cases", lambda limit=100: expected)
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/intelligence/priorities"
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_cross_layer_case_priorities_endpoint_validates_limit():
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/intelligence/priorities?limit=101"
    )
    assert response.status_code == 422


def test_cross_layer_case_trends_endpoint(monkeypatch):
    expected = {
        "available": True,
        "cases_analysed": 2,
        "recurring_pattern_count": 1,
        "attack_confirmed": False,
    }
    monkeypatch.setattr(network, "analyse_cross_layer_case_trends", lambda limit=100: expected)
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/intelligence/trends"
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_cross_layer_case_trends_endpoint_validates_limit():
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/intelligence/trends?limit=101"
    )
    assert response.status_code == 422


def test_cross_layer_recommendation_outcomes_endpoint(monkeypatch):
    expected = {
        "available": True,
        "recommendation_count": 3,
        "reviewed_recommendation_count": 1,
        "pending_review_count": 2,
        "attack_confirmed": False,
    }
    monkeypatch.setattr(
        network,
        "analyse_cross_layer_recommendation_outcomes",
        lambda limit=100: expected,
    )
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/intelligence/recommendation-outcomes"
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_cross_layer_recommendation_outcomes_endpoint_validates_limit():
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/intelligence/recommendation-outcomes?limit=101"
    )
    assert response.status_code == 422


def test_cross_layer_dashboard_endpoint(monkeypatch):
    expected = {
        "available": True,
        "case_summary": {"cases_analysed": 2},
        "recurrence_summary": {"recurring_pattern_count": 1},
        "recommendation_summary": {"pending_review_count": 3},
        "attack_confirmed": False,
    }
    monkeypatch.setattr(network, "build_cross_layer_dashboard_summary", lambda limit=100: expected)
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/intelligence/dashboard"
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_cross_layer_dashboard_endpoint_validates_limit():
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/intelligence/dashboard?limit=101"
    )
    assert response.status_code == 422



def test_cross_layer_evidence_quality_endpoint(monkeypatch):
    expected = {
        "available": True,
        "cases_analysed": 1,
        "summary": {"cases_with_multi_source_agreement": 1},
        "attack_confirmed": False,
    }
    monkeypatch.setattr(network, "assess_cross_layer_evidence_quality", lambda limit=100: expected)
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/intelligence/evidence-quality"
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_cross_layer_evidence_quality_endpoint_validates_limit():
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/intelligence/evidence-quality?limit=101"
    )
    assert response.status_code == 422


def test_cross_layer_case_provenance_endpoint(monkeypatch):
    expected = {
        "available": True,
        "status": "integrity_match",
        "integrity_match": True,
        "tampering_confirmed": False,
    }
    monkeypatch.setattr(
        network, "verify_cross_layer_case_provenance", lambda case_id: expected
    )
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/9/provenance"
    )
    assert response.status_code == 200
    assert response.json() == expected


def test_cross_layer_case_provenance_endpoint_returns_not_found(monkeypatch):
    def missing(case_id):
        raise LookupError("Cross-layer investigation case was not found.")

    monkeypatch.setattr(network, "verify_cross_layer_case_provenance", missing)
    response = client.get(
        "/api/v1/network/security/cross-layer-cases/999/provenance"
    )
    assert response.status_code == 404
