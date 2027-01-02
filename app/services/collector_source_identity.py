"""Locally configured identities for NEXUS-owned evidence collectors."""

import os

ENVIRONMENT_KEYS = {
    "dns_answer": "NEXUS_SOURCE_ID_DNS_ANSWER",
    "lan_discovery": "NEXUS_SOURCE_ID_LAN_DISCOVERY",
    "service_exposure": "NEXUS_SOURCE_ID_SERVICE_EXPOSURE",
    "health_alert": "NEXUS_SOURCE_ID_HEALTH_ALERT",
}


def configured_collector_source_id(source_category: object) -> str | None:
    """Return a bounded local source label; caller-supplied events are never mapped."""
    if not isinstance(source_category, str):
        return None
    environment_key = ENVIRONMENT_KEYS.get(source_category)
    if environment_key is None:
        return None
    source_id = os.getenv(environment_key, "").strip()
    if (
        not source_id
        or len(source_id) > 120
        or any(ord(character) < 32 for character in source_id)
    ):
        return None
    return source_id
