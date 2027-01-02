"""NEXUS application entry point."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

from app.api.external_anchor import router as external_anchor_router
from app.api.identity import router as identity_router
from app.api.network import router as network_router
from app.core.config import settings
from app.services.monitoring import start_monitoring_worker


@asynccontextmanager
async def lifespan(application: FastAPI):
    """Manage the optional periodic health-monitoring worker lifecycle."""
    worker = await start_monitoring_worker()
    application.state.monitoring_enabled = worker is not None
    if worker is not None:
        stop_event, task = worker
        try:
            yield
        finally:
            stop_event.set()
            await task
    else:
        yield


app = FastAPI(
    title=settings.app_name,
    version="0.2.0",
    description="Network reliability and cybersecurity intelligence platform.",
    lifespan=lifespan,
)

app.include_router(network_router)
app.include_router(external_anchor_router)
app.include_router(identity_router)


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


@app.get("/health/monitoring", tags=["Health"])
def monitoring_status() -> dict[str, object]:
    """Report whether scheduled monitoring is enabled in this process."""
    return {
        "enabled": bool(getattr(app.state, "monitoring_enabled", False)),
        "mode": "in_process",
        "note": "Monitoring runs only when explicitly enabled by environment configuration.",
    }
