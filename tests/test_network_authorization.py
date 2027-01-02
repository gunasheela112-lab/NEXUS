"""Authentication and role enforcement tests for network API routes."""

from fastapi.testclient import TestClient

from app.api import network
from app.main import app

client = TestClient(app)
BOOTSTRAP = "synthetic-network-auth-bootstrap-secret-0000"
ADMIN_PASSWORD = "synthetic-admin-password-long"
ANALYST_PASSWORD = "synthetic-analyst-password-long"


def test_network_routes_require_sessions_and_threat_import_is_admin_only(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("NEXUS_DATABASE_PATH", str(tmp_path / "network-auth.db"))
    monkeypatch.setenv("NEXUS_IDENTITY_BOOTSTRAP_TOKEN", BOOTSTRAP)
    monkeypatch.delenv("NEXUS_ANCHOR_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("NEXUS_ANCHOR_ANALYST_TOKEN", raising=False)

    analyst_dependency = network.router.dependencies[0].dependency
    app.dependency_overrides.pop(analyst_dependency, None)

    monkeypatch.setattr(network, "get_network_interfaces", lambda: [])
    monkeypatch.setattr(
        network,
        "import_threat_indicators",
        lambda indicators: {"imported_count": len(indicators)},
    )

    unauthenticated = client.get("/api/v1/network/interfaces")
    assert unauthenticated.status_code == 401

    bootstrap = client.post(
        "/api/v1/identity/bootstrap",
        json={
            "username": "networkadmin",
            "password": ADMIN_PASSWORD,
            "bootstrap_token": BOOTSTRAP,
        },
    )
    assert bootstrap.status_code == 201

    admin_login = client.post(
        "/api/v1/identity/login",
        json={"username": "networkadmin", "password": ADMIN_PASSWORD},
    )
    assert admin_login.status_code == 200
    admin_token = admin_login.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    created = client.post(
        "/api/v1/identity/operators",
        json={
            "username": "networkanalyst",
            "password": ANALYST_PASSWORD,
            "role": "analyst",
        },
        headers=admin_headers,
    )
    assert created.status_code == 201

    analyst_login = client.post(
        "/api/v1/identity/login",
        json={"username": "networkanalyst", "password": ANALYST_PASSWORD},
    )
    assert analyst_login.status_code == 200
    analyst_headers = {
        "Authorization": f"Bearer {analyst_login.json()['access_token']}"
    }

    analyst_read = client.get(
        "/api/v1/network/interfaces", headers=analyst_headers
    )
    assert analyst_read.status_code == 200

    admin_read = client.get("/api/v1/network/interfaces", headers=admin_headers)
    assert admin_read.status_code == 200

    indicators = {
        "indicators": [
            {
                "indicator_type": "domain",
                "indicator_value": "malware.example",
                "source": "Synthetic test feed",
            }
        ]
    }
    analyst_import = client.post(
        "/api/v1/network/security/threat-intelligence/import",
        json=indicators,
        headers=analyst_headers,
    )
    assert analyst_import.status_code == 403

    admin_import = client.post(
        "/api/v1/network/security/threat-intelligence/import",
        json=indicators,
        headers=admin_headers,
    )
    assert admin_import.status_code == 200
    assert admin_import.json()["imported_count"] == 1

    app.dependency_overrides[analyst_dependency] = lambda: "admin"


def test_network_routes_reject_static_anchor_tokens(monkeypatch, tmp_path):
    monkeypatch.setenv("NEXUS_DATABASE_PATH", str(tmp_path / "static-token.db"))
    static_token = "synthetic-admin-static-token-" + "x" * 20
    monkeypatch.setenv("NEXUS_ANCHOR_ADMIN_TOKEN", static_token)
    monkeypatch.setenv("NEXUS_ANCHOR_ANALYST_TOKEN", "synthetic-analyst-static-token-" + "y" * 20)

    analyst_dependency = network.router.dependencies[0].dependency
    app.dependency_overrides.pop(analyst_dependency, None)

    response = client.get(
        "/api/v1/network/interfaces",
        headers={"Authorization": f"Bearer {static_token}"},
    )
    assert response.status_code == 401

    app.dependency_overrides[analyst_dependency] = lambda: "admin"
