"""Security tests for the authenticated external anchor API."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
ADMIN = "synthetic-admin-token-for-tests-000000000000"
ANALYST = "synthetic-analyst-token-for-tests-00000000"


def test_anchor_api_fails_closed_without_authentication_configuration(monkeypatch):
    monkeypatch.delenv("NEXUS_ANCHOR_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("NEXUS_ANCHOR_ANALYST_TOKEN", raising=False)

    response = client.get(
        "/api/v1/security/external-anchors/keys",
        headers={"Authorization": f"Bearer {ADMIN}"},
    )

    assert response.status_code == 503


def test_anchor_key_administration_requires_admin_role(monkeypatch, tmp_path):
    monkeypatch.setenv("NEXUS_ANCHOR_ADMIN_TOKEN", ADMIN)
    monkeypatch.setenv("NEXUS_ANCHOR_ANALYST_TOKEN", ANALYST)
    monkeypatch.setenv("NEXUS_DATABASE_PATH", str(tmp_path / "anchor-api.db"))

    missing = client.get("/api/v1/security/external-anchors/keys")
    analyst = client.get(
        "/api/v1/security/external-anchors/keys",
        headers={"Authorization": f"Bearer {ANALYST}"},
    )
    admin = client.get(
        "/api/v1/security/external-anchors/keys",
        headers={"Authorization": f"Bearer {ADMIN}"},
    )

    assert missing.status_code == 401
    assert analyst.status_code == 403
    assert admin.status_code == 200
    assert admin.json() == {"available": True, "count": 0, "keys": []}


def test_analyst_can_verify_but_response_is_privacy_minimised(monkeypatch):
    monkeypatch.setenv("NEXUS_ANCHOR_ADMIN_TOKEN", ADMIN)
    monkeypatch.setenv("NEXUS_ANCHOR_ANALYST_TOKEN", ANALYST)

    def fake_verify(case_id, receipt):
        assert case_id == 7
        assert receipt == {"format": "synthetic"}
        return {
            "available": True,
            "status": "external_anchor_verified",
            "local_integrity_verified": True,
            "receipt_consistent": True,
            "signature_verified": True,
            "receipt_authenticated": True,
            "external_anchor_verified": True,
            "signature_status": "signature_verified",
            "signature_algorithm": "Ed25519",
            "signature_key_id": "synthetic-key",
            "anchor_reference": "synthetic-reference",
            "provider": "must-not-be-returned",
            "object_reference": "must-not-be-returned",
            "limitations": ["Synthetic limitation."],
        }

    from app.api import external_anchor

    original = external_anchor.verify_external_anchor_end_to_end
    external_anchor.verify_external_anchor_end_to_end = fake_verify
    try:
        response = client.post(
            "/api/v1/security/external-anchors/cases/7/verify",
            json={"receipt": {"format": "synthetic"}},
            headers={"Authorization": f"Bearer {ANALYST}"},
        )
    finally:
        external_anchor.verify_external_anchor_end_to_end = original

    assert response.status_code == 200
    result = response.json()
    assert result["external_anchor_verified"] is True
    assert result["signature_key_id"] == "synthetic-key"
    assert "provider" not in result
    assert "object_reference" not in result


def test_admin_token_also_has_analyst_verification_permission(monkeypatch):
    monkeypatch.setenv("NEXUS_ANCHOR_ADMIN_TOKEN", ADMIN)
    monkeypatch.delenv("NEXUS_ANCHOR_ANALYST_TOKEN", raising=False)

    from app.api import external_anchor

    original = external_anchor.verify_external_anchor_end_to_end
    external_anchor.verify_external_anchor_end_to_end = lambda case_id, receipt: {
        "available": False,
        "status": "local_integrity_not_verified",
        "local_integrity_verified": False,
        "receipt_consistent": False,
        "signature_verified": False,
        "receipt_authenticated": False,
        "external_anchor_verified": False,
        "limitations": [],
    }
    try:
        response = client.post(
            "/api/v1/security/external-anchors/cases/1/verify",
            json={"receipt": {}},
            headers={"Authorization": f"Bearer {ADMIN}"},
        )
    finally:
        external_anchor.verify_external_anchor_end_to_end = original

    assert response.status_code == 200
    assert response.json()["external_anchor_verified"] is False


def test_anchor_api_rejects_identical_admin_and_analyst_tokens(monkeypatch):
    monkeypatch.setenv("NEXUS_ANCHOR_ADMIN_TOKEN", ADMIN)
    monkeypatch.setenv("NEXUS_ANCHOR_ANALYST_TOKEN", ADMIN)

    response = client.get(
        "/api/v1/security/external-anchors/keys",
        headers={"Authorization": f"Bearer {ADMIN}"},
    )

    assert response.status_code == 503
