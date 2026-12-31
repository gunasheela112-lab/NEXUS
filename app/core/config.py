"""Environment-based configuration for NEXUS."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    """Application settings loaded from environment variables."""

    app_name: str = "NEXUS"
    environment: str = "development"

    @classmethod
    def from_environment(cls) -> "Settings":
        """Create settings using environment variables with safe defaults."""
        return cls(
            app_name=os.getenv("NEXUS_APP_NAME", "NEXUS"),
            environment=os.getenv("NEXUS_ENVIRONMENT", "development"),
        )


settings = Settings.from_environment()
