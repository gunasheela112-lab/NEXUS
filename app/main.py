"""NEXUS application entry point."""

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

from app.api.network import router as network_router
from app.core.config import settings

app = FastAPI(
    title=settings.app_name,
    version="0.2.0",
    description="Network reliability and cybersecurity intelligence platform.",
)

app.include_router(network_router)


@app.get("/", tags=["General"])
def root() -> dict[str, str]:
    """Return basic API information."""
    return {
        "name": settings.app_name,
        "status": "running",
        "message": "NEXUS foundation is ready.",
    }


@app.get("/dashboard", tags=["Dashboard"], include_in_schema=False)
def dashboard() -> FileResponse:
    """Serve the NEXUS monitoring dashboard."""
    dashboard_path = Path(__file__).resolve().parent.parent / "frontend" / "index.html"
    return FileResponse(dashboard_path, media_type="text/html")


@app.get("/health", tags=["Health"])
def health_check() -> dict[str, str]:
    """Report application health."""
    return {"status": "healthy"}
