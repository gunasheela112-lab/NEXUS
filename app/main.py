"""NEXUS application entry point."""

from fastapi import FastAPI

from app.core.config import settings

app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Network reliability and cybersecurity intelligence platform.",
)


@app.get("/", tags=["General"])
def root() -> dict[str, str]:
    """Return basic API information."""
    return {
        "name": settings.app_name,
        "status": "running",
        "message": "NEXUS foundation is ready.",
    }


@app.get("/health", tags=["Health"])
def health_check() -> dict[str, str]:
    """Report application health."""
    return {"status": "healthy"}
