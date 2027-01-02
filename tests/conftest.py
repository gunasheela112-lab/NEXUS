"""Shared test isolation for protected NEXUS network API routes."""

import pytest

from app.api import network
from app.main import app


@pytest.fixture(autouse=True)
def allow_existing_network_route_tests():
    """Keep existing route unit tests focused on handlers, not authentication."""
    dependency = network.router.dependencies[0].dependency
    app.dependency_overrides[dependency] = lambda: "admin"
    yield
    app.dependency_overrides.pop(dependency, None)
