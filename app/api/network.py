"""Network information API routes."""

from fastapi import APIRouter

from app.services.connectivity import get_connectivity_checks
from app.services.network import get_network_interfaces

router = APIRouter(prefix="/api/v1/network", tags=["Network"])


@router.get("/interfaces")
def list_network_interfaces() -> dict[str, object]:
    """List local network interfaces and their IP addresses."""
    return {"interfaces": get_network_interfaces()}


@router.get("/connectivity")
def check_network_connectivity() -> dict[str, object]:
    """Check TCP reachability and connection latency to known public endpoints."""
    checks = get_connectivity_checks()
    return {
        "checks": checks,
        "reachable_count": sum(check["reachable"] is True for check in checks),
        "total_count": len(checks),
    }
