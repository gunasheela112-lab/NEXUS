"""Network information API routes."""

from fastapi import APIRouter

from app.services.network import get_network_interfaces

router = APIRouter(prefix="/api/v1/network", tags=["Network"])


@router.get("/interfaces")
def list_network_interfaces() -> dict[str, object]:
    """List local network interfaces and their IP addresses."""
    return {"interfaces": get_network_interfaces()}
