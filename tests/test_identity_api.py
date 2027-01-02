"""HTTP tests for NEXUS operator identity endpoints."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
BOOTSTRAP = "synthetic-identity-bootstrap-secret-000000"
ADMIN_PASSWORD = "synthetic-admin-password-long"
ANALYST_PASSWORD = "synthetic-analyst-password-long"


def test_bootstrap_login_and_session_protected_admin_route(monkeypatch, tmp_path):
    monkeypatch.setenv("NEXUS_DATABASE_PATH", str(tmp_path / "identity-api.db"))
    monkeypatch.setenv("NEXUS_IDENTITY_BOOTSTRAP_TOKEN", BOOTSTRAP)
    monkeypatch.delenv("NEXUS_ANCHOR_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("NEXUS_ANCHOR_ANALYST_TOKEN", raising=False)

    bootstrap = client.post(
        "/api/v1/identity/bootstrap",
        json={
            "username": "syntheticadmin",
            "password": ADMIN_PASSWORD,
            "bootstrap_token": BOOTSTRAP,
        },
    )
    assert bootstrap.status_code == 201

    second_bootstrap = client.post(
        "/api/v1/identity/bootstrap",
        json={
            "username": "anotheradmin",
            "password": ADMIN_PASSWORD,
            "bootstrap_token": BOOTSTRAP,
        },
    )
    assert second_bootstrap.status_code == 403

    login = client.post(
        "/api/v1/identity/login",
        json={"username": "syntheticadmin", "password": ADMIN_PASSWORD},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    assert len(token) >= 40

    accounts = client.get(
        "/api/v1/identity/operators",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert accounts.status_code == 200
    assert accounts.json()["count"] == 1

    logout = client.post(
        "/api/v1/identity/logout",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert logout.status_code == 200
    assert logout.json()["revoked"] is True

    denied = client.get(
        "/api/v1/identity/operators",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert denied.status_code == 403


def test_admin_creates_analyst_and_analyst_cannot_manage_accounts(monkeypatch, tmp_path):
    monkeypatch.setenv("NEXUS_DATABASE_PATH", str(tmp_path / "identity-roles.db"))
    monkeypatch.setenv("NEXUS_IDENTITY_BOOTSTRAP_TOKEN", BOOTSTRAP)
    monkeypatch.delenv("NEXUS_ANCHOR_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("NEXUS_ANCHOR_ANALYST_TOKEN", raising=False)

    bootstrap = client.post(
        "/api/v1/identity/bootstrap",
        json={
            "username": "roleadmin",
            "password": ADMIN_PASSWORD,
            "bootstrap_token": BOOTSTRAP,
        },
    )
    assert bootstrap.status_code == 201
    admin_login = client.post(
        "/api/v1/identity/login",
        json={"username": "roleadmin", "password": ADMIN_PASSWORD},
    )
    admin_token = admin_login.json()["access_token"]

    created = client.post(
        "/api/v1/identity/operators",
        json={
            "username": "roleanalyst",
            "password": ANALYST_PASSWORD,
            "role": "analyst",
        },
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert created.status_code == 201

    analyst_login = client.post(
        "/api/v1/identity/login",
        json={"username": "roleanalyst", "password": ANALYST_PASSWORD},
    )
    analyst_token = analyst_login.json()["access_token"]
    denied = client.get(
        "/api/v1/identity/operators",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert denied.status_code == 403

    from app.api import external_anchor

    original = external_anchor.verify_external_anchor_end_to_end
    external_anchor.verify_external_anchor_end_to_end = lambda case_id, receipt: {
        "available": True,
        "status": "receipt_consistent_signature_unverified",
        "local_integrity_verified": True,
        "receipt_consistent": True,
        "signature_verified": False,
        "receipt_authenticated": False,
        "external_anchor_verified": False,
        "limitations": [],
    }
    try:
        verify = client.post(
            "/api/v1/security/external-anchors/cases/1/verify",
            json={"receipt": {}},
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
    finally:
        external_anchor.verify_external_anchor_end_to_end = original
    assert verify.status_code == 200
    assert verify.json()["external_anchor_verified"] is False


def test_login_rejects_invalid_credentials(monkeypatch, tmp_path):
    monkeypatch.setenv("NEXUS_DATABASE_PATH", str(tmp_path / "identity-login.db"))
    monkeypatch.setenv("NEXUS_IDENTITY_BOOTSTRAP_TOKEN", BOOTSTRAP)

    client.post(
        "/api/v1/identity/bootstrap",
        json={
            "username": "loginadmin",
            "password": ADMIN_PASSWORD,
            "bootstrap_token": BOOTSTRAP,
        },
    )
    response = client.post(
        "/api/v1/identity/login",
        json={"username": "loginadmin", "password": "wrong-password"},
    )
    assert response.status_code == 401
