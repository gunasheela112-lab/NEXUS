"""Offline IEEE MAC address block registry lookup.

The registry is supplied locally by the operator. NEXUS never transmits MAC
addresses or registry queries to an external service.
"""

import csv
import os
import re
from pathlib import Path
from typing import Any

DEFAULT_REGISTRY_PATH = Path("data/oui_registry.csv")
HEX_LENGTHS = (9, 7, 6)


def _registry_path(registry_path: str | Path | None = None) -> Path:
    configured = registry_path or os.getenv("NEXUS_OUI_REGISTRY_PATH")
    return Path(configured) if configured else DEFAULT_REGISTRY_PATH


def load_oui_registry(
    registry_path: str | Path | None = None,
) -> dict[str, str]:
    """Load IEEE MA-L, MA-M, or MA-S CSV assignments from a local file."""
    path = _registry_path(registry_path)
    if not path.is_file():
        return {}

    assignments: dict[str, str] = {}
    with path.open("r", encoding="utf-8-sig", newline="") as registry_file:
        reader = csv.DictReader(registry_file)
        if not reader.fieldnames:
            return {}
        columns = {name.strip().casefold(): name for name in reader.fieldnames}
        assignment_column = columns.get("assignment")
        organization_column = columns.get("organization name")
        if not assignment_column or not organization_column:
            return {}

        for row in reader:
            raw_assignment = row.get(assignment_column, "")
            organization = row.get(organization_column, "")
            if not isinstance(raw_assignment, str) or not isinstance(organization, str):
                continue
            prefix = re.sub(r"[^0-9a-fA-F]", "", raw_assignment).upper()
            vendor = organization.strip()
            if len(prefix) in HEX_LENGTHS and vendor:
                assignments[prefix] = vendor
    return assignments


def _normalise_mac(mac_address: Any) -> str | None:
    if not isinstance(mac_address, str):
        return None
    compact = re.sub(r"[^0-9a-fA-F]", "", mac_address)
    if len(compact) != 12 or not re.fullmatch(r"[0-9a-fA-F]{12}", compact):
        return None
    return compact.upper()


def lookup_mac_vendor(
    mac_address: Any,
    registry: dict[str, str],
) -> dict[str, str | None]:
    """Resolve a universal unicast MAC using longest local assignment prefix."""
    compact = _normalise_mac(mac_address)
    if compact is None:
        return {
            "vendor": "Not resolved: invalid or unavailable MAC address",
            "status": "invalid_mac",
            "assignment": None,
        }

    first_octet = int(compact[:2], 16)
    if first_octet & 1:
        return {
            "vendor": "Not resolved: multicast MAC address",
            "status": "multicast",
            "assignment": None,
        }
    if first_octet & 2:
        return {
            "vendor": "Not resolved: locally administered MAC address",
            "status": "locally_administered",
            "assignment": None,
        }
    if not registry:
        return {
            "vendor": "Not resolved: local IEEE registry is not configured",
            "status": "not_configured",
            "assignment": None,
        }

    for length in HEX_LENGTHS:
        prefix = compact[:length]
        vendor = registry.get(prefix)
        if vendor:
            return {"vendor": vendor, "status": "resolved", "assignment": prefix}
    return {
        "vendor": "Not found in local IEEE registry",
        "status": "not_found",
        "assignment": None,
    }
