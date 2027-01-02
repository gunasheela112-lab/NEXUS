"""Regression tests for operator login abuse throttling."""

from fastapi.testclient import TestClient

from app.core.login_throttle import reset_login_throttle
from app.main import app

client = TestClient(app)
BOOTSTRAP = "synthetic-throttle-bootstrap-secret-000000"
PASSWORD = "synthetic-throttle-admin-password"


def _bootstrap(monkeypatch, tmp_path):
    monkeypatch.setenv("NEXUS_DATABASE_PATH", str(tmp_path / "login-throttle.db"))
    monkeypatch.setenv("NEXUS_IDENTITY_BOOTSTRAP_TOKEN", BOOTSTRAP)
    response = client.post(
        "/api/v1/identity/bootstrap",
        json={
            "username": "throttleadmin",
            "password": PASSWORD,
            "bootstrap_token": BOOTSTRAP,
        },
    )
    assert response.status_code == 201


def test_login_is_throttled_after_five_failed_attempts(monkeypatch, tmp_path):
    reset_login_throttle()
    _bootstrap(monkeypatch, tmp_path)

    for _ in range(5):
        response = client.post(
            "/api/v1/identity/login",
            json={"username": "throttleadmin", "password": "incorrect-password"},
        )
        assert response.status_code == 401

    limited = client.post(
        "/api/v1/identity/login",
        json={"username": "throttleadmin", "password": "incorrect-password"},
    )
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0
    assert "Too many sign-in attempts" in limited.json()["detail"]
    reset_login_throttle()


def test_successful_login_clears_prior_failures(monkeypatch, tmp_path):
    reset_login_throttle()
    _bootstrap(monkeypatch, tmp_path)

    for _ in range(3):
        response = client.post(
            "/api/v1/identity/login",
            json={"username": "throttleadmin", "password": "incorrect-password"},
        )
        assert response.status_code == 401

    success = client.post(
        "/api/v1/identity/login",
        json={"username": "throttleadmin", "password": PASSWORD},
    )
    assert success.status_code == 200
    assert success.json()["token_type"] == "bearer"

    for _ in range(5):
        response = client.post(
            "/api/v1/identity/login",
            json={"username": "throttleadmin", "password": "incorrect-password"},
        )
        assert response.status_code == 401

    limited = client.post(
        "/api/v1/identity/login",
        json={"username": "throttleadmin", "password": "incorrect-password"},
    )
    assert limited.status_code == 429
    reset_login_throttle()
