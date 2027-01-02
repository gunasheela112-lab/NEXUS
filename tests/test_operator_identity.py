"""Tests for individual NEXUS operator accounts and revocable sessions."""

import sqlite3
import time

import pytest

from app.services.operator_identity import (
    bootstrap_first_admin,
    create_operator_account,
    list_operator_accounts,
    login_operator,
    resolve_operator_session,
    revoke_operator_session,
    update_operator_access,
)


def test_first_admin_bootstrap_is_one_time_and_requires_secret(monkeypatch, tmp_path):
    db = tmp_path / "identity.db"
    monkeypatch.setenv("NEXUS_IDENTITY_BOOTSTRAP_TOKEN", "synthetic-bootstrap-secret-000000000000")
    with pytest.raises(PermissionError):
        bootstrap_first_admin("rootadmin", "a-long-synthetic-password", "wrong-token", db)

    created = bootstrap_first_admin(
        "rootadmin",
        "a-long-synthetic-password",
        "synthetic-bootstrap-secret-000000000000",
        db,
    )
    assert created["role"] == "admin"
    with pytest.raises(PermissionError):
        bootstrap_first_admin(
            "anotheradmin",
            "another-long-synthetic-password",
            "synthetic-bootstrap-secret-000000000000",
            db,
        )


def test_password_hash_is_not_stored_as_plaintext_and_login_issues_session(tmp_path):
    db = tmp_path / "identity.db"
    create_operator_account("analyst01", "synthetic-password-long", "analyst", db)

    with sqlite3.connect(db) as connection:
        stored = connection.execute(
            "SELECT password_hash FROM nexus_operators WHERE username = ?",
            ("analyst01",),
        ).fetchone()[0]
        session_count_before = connection.execute(
            "SELECT COUNT(*) FROM nexus_operator_sessions"
        ).fetchone()[0]

    assert stored != "synthetic-password-long"
    assert stored.startswith("pbkdf2_sha256$")
    assert session_count_before == 0

    with pytest.raises(PermissionError):
        login_operator("analyst01", "incorrect-password", db)

    session = login_operator("analyst01", "synthetic-password-long", db)
    assert session["token_type"] == "bearer"
    assert session["operator"]["role"] == "analyst"
    assert resolve_operator_session(session["access_token"], db)["username"] == "analyst01"

    with sqlite3.connect(db) as connection:
        token_hash = connection.execute(
            "SELECT token_hash FROM nexus_operator_sessions"
        ).fetchone()[0]
    assert token_hash != session["access_token"]


def test_logout_revokes_session_and_disabled_account_revokes_all_sessions(tmp_path):
    db = tmp_path / "identity.db"
    account = create_operator_account("analyst02", "synthetic-password-long", "analyst", db)
    first = login_operator("analyst02", "synthetic-password-long", db)
    assert revoke_operator_session(first["access_token"], db) is True
    assert resolve_operator_session(first["access_token"], db) is None

    second = login_operator("analyst02", "synthetic-password-long", db)
    update_operator_access(account["operator_id"], "analyst", False, db)
    assert resolve_operator_session(second["access_token"], db) is None


def test_role_changes_are_reflected_in_existing_sessions(tmp_path):
    db = tmp_path / "identity.db"
    account = create_operator_account("analyst03", "synthetic-password-long", "analyst", db)
    session = login_operator("analyst03", "synthetic-password-long", db)

    assert resolve_operator_session(session["access_token"], db)["role"] == "analyst"
    update_operator_access(account["operator_id"], "admin", True, db)
    assert resolve_operator_session(session["access_token"], db)["role"] == "admin"


def test_account_listing_never_exposes_password_hashes_or_sessions(tmp_path):
    db = tmp_path / "identity.db"
    create_operator_account("analyst04", "synthetic-password-long", "analyst", db)
    listing = list_operator_accounts(db)

    assert listing["count"] == 1
    assert listing["operators"][0]["username"] == "analyst04"
    assert "password_hash" not in str(listing)
    assert "token" not in str(listing).lower()


def test_invalid_password_and_duplicate_username_are_rejected(tmp_path):
    db = tmp_path / "identity.db"
    with pytest.raises(ValueError):
        create_operator_account("analyst05", "short", "analyst", db)
    create_operator_account("analyst05", "synthetic-password-long", "analyst", db)
    with pytest.raises(ValueError):
        create_operator_account("ANALYST05", "another-synthetic-password", "analyst", db)



def test_last_active_admin_cannot_be_demoted_or_disabled(tmp_path):
    db = tmp_path / "identity.db"
    admin = create_operator_account("soleadmin", "synthetic-password-long", "admin", db)

    with pytest.raises(ValueError, match="last active administrator"):
        update_operator_access(admin["operator_id"], "analyst", True, db)
    with pytest.raises(ValueError, match="last active administrator"):
        update_operator_access(admin["operator_id"], "admin", False, db)



def test_login_prunes_only_sessions_older_than_retention_window(tmp_path):
    db = tmp_path / "session-retention.db"
    account = create_operator_account(
        "retentionadmin", "synthetic-password-long", "admin", db
    )
    now = time.time()
    old = now - (31 * 24 * 60 * 60)
    recent = now - (2 * 24 * 60 * 60)

    with sqlite3.connect(db) as connection:
        connection.execute(
            """INSERT INTO nexus_operator_sessions
               (operator_id, token_hash, created_at, expires_at, revoked_at)
               VALUES (?, ?, ?, ?, ?)""",
            (account["operator_id"], "old-revoked-hash", old, now + 1000, old),
        )
        connection.execute(
            """INSERT INTO nexus_operator_sessions
               (operator_id, token_hash, created_at, expires_at, revoked_at)
               VALUES (?, ?, ?, ?, NULL)""",
            (account["operator_id"], "old-expired-hash", old, old, None),
        )
        connection.execute(
            """INSERT INTO nexus_operator_sessions
               (operator_id, token_hash, created_at, expires_at, revoked_at)
               VALUES (?, ?, ?, ?, NULL)""",
            (account["operator_id"], "recent-expired-hash", recent, recent, None),
        )
        connection.execute(
            """INSERT INTO nexus_operator_sessions
               (operator_id, token_hash, created_at, expires_at, revoked_at)
               VALUES (?, ?, ?, ?, ?)""",
            (account["operator_id"], "recent-revoked-hash", recent, now + 1000, recent),
        )

    login_operator("retentionadmin", "synthetic-password-long", db)

    with sqlite3.connect(db) as connection:
        remaining = {
            row[0]
            for row in connection.execute(
                "SELECT token_hash FROM nexus_operator_sessions"
            ).fetchall()
        }

    assert "old-revoked-hash" not in remaining
    assert "old-expired-hash" not in remaining
    assert "recent-expired-hash" in remaining
    assert "recent-revoked-hash" in remaining
