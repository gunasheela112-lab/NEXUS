"""Unified read-only gateway and infrastructure health intelligence."""

from pathlib import Path
from typing import Any

from app.services.device_intelligence import build_device_intelligence
from app.services.health_history import get_health_check_history
from app.services.network_context import get_network_context
from app.services.network_health import get_network_health


def build_infrastructure_intelligence(
    domain: str = "example.com",
    history_limit: int = 50,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Combine configured gateway/DNS, bounded health checks, device and health history."""
    context = get_network_context()
    health = get_network_health(domain=domain)
    devices = build_device_intelligence(db_path=db_path)
    history = get_health_check_history(limit=history_limit, db_path=db_path)

    findings: list[dict[str, Any]] = []
    gateway = health.get("gateway")
    if context.get("default_gateway") is None:
        findings.append({
            "signal": "gateway_not_configured_or_unavailable",
            "priority": "review",
            "evidence": ["No default IPv4 gateway was returned by local configuration discovery."],
            "interpretation": (
                "The host may have no active IPv4 default route, or the platform query "
                "may be unavailable."
            ),
        })
    elif isinstance(gateway, dict) and gateway.get("reachable") is False:
        findings.append({
            "signal": "gateway_did_not_answer_icmp",
            "priority": "review",
            "evidence": [str(gateway.get("error") or "No successful ICMP echo response.")],
            "interpretation": (
                "ICMP filtering or host policy may explain the result; "
                "this does not prove gateway failure."
            ),
        })

    dns_results = health.get("dns_servers", [])
    if not dns_results:
        findings.append({
            "signal": "no_configured_dns_servers_observed",
            "priority": "review",
            "evidence": ["Local configuration discovery returned no DNS server addresses."],
            "interpretation": (
                "DNS may be supplied by an interface-specific or encrypted resolver "
                "configuration not exposed by this query."
            ),
        })
    elif not any(item.get("resolves") is True for item in dns_results):
        findings.append({
            "signal": "no_configured_dns_server_resolved_test_query",
            "priority": "review",
            "evidence": [
                (
                    f"{len(dns_results)} configured DNS server(s) were checked; "
                    "none returned a successful test answer."
                )
            ],
            "interpretation": (
                "Filtering, transient failure, resolver policy, or test-domain "
                "behaviour may explain the result."
            ),
        })

    targets = history.get("targets", [])
    degraded_targets = [
        item for item in targets
        if item.get("latest_reachable") is False or item.get("availability_percent", 100) < 90
    ]
    if degraded_targets:
        findings.append({
            "signal": "historical_target_availability_needs_review",
            "priority": "review",
            "evidence": [
                (
                    f"{len(degraded_targets)} monitored target(s) have a latest failure "
                    "or availability below 90%."
                )
            ],
            "targets": [
                {
                    "name": item.get("name"),
                    "availability_percent": item.get("availability_percent"),
                    "latest_reachable": item.get("latest_reachable"),
                }
                for item in degraded_targets
            ],
            "interpretation": (
                "Historical TCP check results indicate availability changes, "
                "not a confirmed infrastructure root cause."
            ),
        })

    return {
        "available": any(
            source.get("available")
            for source in (context, health, devices, history)
        ),
        "gateway_configuration": context,
        "gateway_and_dns_health": health,
        "device_inventory": {
            "available": devices.get("available", False),
            "device_count": devices.get("count", 0),
            "events": devices.get("events", [])[:100],
            "limitations": devices.get("limitations", []),
        },
        "historical_health": {
            "available": history.get("available", False),
            "targets": history.get("targets", []),
            "run_count": history.get("count", 0),
        },
        "finding_count": len(findings),
        "findings": findings,
        "execution_mode": "read_only_bounded_checks",
        "attack_confirmed": False,
        "root_cause_confirmed": False,
        "limitations": [
            (
                "Gateway ICMP and DNS checks are bounded read-only probes "
                "performed when this endpoint is requested."
            ),
            (
                "A failed ICMP or DNS response may reflect filtering, resolver "
                "policy, or transient conditions."
            ),
            (
                "Configured gateway and DNS values are local operating-system "
                "configuration, not verified trust decisions."
            ),
            (
                "Device and health history may be incomplete and reflect only "
                "observations previously recorded by NEXUS."
            ),
            (
                "No packet payloads are collected, observations are not sent to "
                "external services, and network settings are not changed."
            ),
        ],
    }
