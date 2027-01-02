"""Local operator accounts and revocable bearer sessions for NEXUS."""

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

_PASSWORD_ITERATIONS = 310_000
_SESSION_LIFETIME_SECONDS = 8 * 60 * 60
_SESSION_RETENTION_SECONDS = 30 * 24 * 60 * 60
_USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{3,64}$")


def _database_path(db_path: str | Path | None = None) -> str:
    return str(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _connect(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = _database_path(db_path)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_operator_identity_store(db_path: str | Path | None = None) -> None:
    """Create identity tables when needed."""
    with _connect(db_path) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS nexus_operators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'analyst')),
                active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nexus_operator_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operator_id INTEGER NOT NULL REFERENCES nexus_operators(id),
                token_hash TEXT NOT NULL UNIQUE,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                revoked_at REAL
            );
            CREATE INDEX IF NOT EXISTS idx_nexus_operator_sessions_token
                ON nexus_operator_sessions(token_hash);
            CREATE INDEX IF NOT EXISTS idx_nexus_operator_sessions_expiry
                ON nexus_operator_sessions(expires_at);
            CREATE INDEX IF NOT EXISTS idx_nexus_operator_sessions_revoked
                ON nexus_operator_sessions(revoked_at);
            """
        )


def _hash_password(password: str) -> str:
    if len(password) < 12 or len(password) > 256:
        raise ValueError("Password must contain between 12 and 256 characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PASSWORD_ITERATIONS
    )
    return "pbkdf2_sha256$" + "$".join(
        (
            str(_PASSWORD_ITERATIONS),
            base64.b64encode(salt).decode("ascii"),
            base64.b64encode(digest).decode("ascii"),
        )
    )


def _verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations_text, salt_text, digest_text = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iterations_text)
        if iterations < 100_000 or iterations > 2_000_000:
            return False
        salt = base64.b64decode(salt_text, validate=True)
        expected = base64.b64decode(digest_text, validate=True)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, UnicodeError):
        return False


def _create_operator(
    connection: sqlite3.Connection,
    username: str,
    password: str,
    role: str,
) -> dict[str, Any]:
    normalized = username.strip()
    if not _USERNAME_PATTERN.fullmatch(normalized):
        raise ValueError("Username must be 3-64 letters, numbers, dots, underscores or hyphens.")
    if role not in {"admin", "analyst"}:
        raise ValueError("Role must be admin or analyst.")
    password_hash = _hash_password(password)
    try:
        cursor = connection.execute(
            """INSERT INTO nexus_operators
               (username, password_hash, role, active, created_at)
               VALUES (?, ?, ?, 1, ?)""",
            (normalized, password_hash, role, time.time()),
        )
    except sqlite3.IntegrityError as exc:
        raise ValueError("Username already exists.") from exc
    return {
        "operator_id": cursor.lastrowid,
        "username": normalized,
        "role": role,
        "active": True,
    }


def bootstrap_first_admin(
    username: str,
    password: str,
    bootstrap_token: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Create the first admin exactly once using a separately configured bootstrap secret."""
    expected = os.getenv("NEXUS_IDENTITY_BOOTSTRAP_TOKEN", "")
    if len(expected) < 32 or not hmac.compare_digest(bootstrap_token, expected):
        raise PermissionError("Identity bootstrap is not authorised.")
    initialize_operator_identity_store(db_path)
    with _connect(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        count = connection.execute("SELECT COUNT(*) FROM nexus_operators").fetchone()[0]
        if count:
            raise PermissionError("Initial administrator has already been created.")
        return _create_operator(connection, username, password, "admin")


def create_operator_account(
    username: str,
    password: str,
    role: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    initialize_operator_identity_store(db_path)
    with _connect(db_path) as connection:
        return _create_operator(connection, username, password, role)


def list_operator_accounts(db_path: str | Path | None = None) -> dict[str, Any]:
    initialize_operator_identity_store(db_path)
    with _connect(db_path) as connection:
        rows = connection.execute(
            """SELECT id, username, role, active, created_at
               FROM nexus_operators ORDER BY id"""
        ).fetchall()
    return {
        "available": True,
        "count": len(rows),
        "operators": [
            {
                "operator_id": row["id"],
                "username": row["username"],
                "role": row["role"],
                "active": bool(row["active"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ],
    }


def update_operator_access(
    operator_id: int,
    role: str,
    active: bool,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    if role not in {"admin", "analyst"}:
        raise ValueError("Role must be admin or analyst.")
    initialize_operator_identity_store(db_path)
    with _connect(db_path) as connection:
        existing = connection.execute(
            "SELECT role, active FROM nexus_operators WHERE id = ?", (operator_id,)
        ).fetchone()
        if existing is None:
            raise LookupError("Operator was not found.")
        if existing["role"] == "admin" and existing["active"] and (
            role != "admin" or not active
        ):
            active_admins = connection.execute(
                "SELECT COUNT(*) FROM nexus_operators WHERE role = 'admin' AND active = 1"
            ).fetchone()[0]
            if active_admins <= 1:
                raise ValueError("The last active administrator cannot be demoted or disabled.")
        connection.execute(
            "UPDATE nexus_operators SET role = ?, active = ? WHERE id = ?",
            (role, int(active), operator_id),
        )
        if not active:
            connection.execute(
                """UPDATE nexus_operator_sessions SET revoked_at = ?
                   WHERE operator_id = ? AND revoked_at IS NULL""",
                (time.time(), operator_id),
            )
        row = connection.execute(
            "SELECT id, username, role, active FROM nexus_operators WHERE id = ?",
            (operator_id,),
        ).fetchone()
    return {
        "operator_id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "active": bool(row["active"]),
    }


def login_operator(
    username: str,
    password: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    initialize_operator_identity_store(db_path)
    with _connect(db_path) as connection:
        row = connection.execute(
            """SELECT id, username, password_hash, role, active
               FROM nexus_operators WHERE username = ? COLLATE NOCASE""",
            (username.strip(),),
        ).fetchone()
        if row is None or not row["active"] or not _verify_password(password, row["password_hash"]):
            raise PermissionError("Invalid username or password.")
        token = secrets.token_urlsafe(32)
        now = time.time()
        retention_cutoff = now - _SESSION_RETENTION_SECONDS
        connection.execute(
            """DELETE FROM nexus_operator_sessions
               WHERE revoked_at IS NOT NULL AND revoked_at < ?""",
            (retention_cutoff,),
        )
        connection.execute(
            """DELETE FROM nexus_operator_sessions
               WHERE revoked_at IS NULL AND expires_at < ?""",
            (retention_cutoff,),
        )
        expires = now + _SESSION_LIFETIME_SECONDS
        connection.execute(
            """INSERT INTO nexus_operator_sessions
               (operator_id, token_hash, created_at, expires_at)
               VALUES (?, ?, ?, ?)""",
            (row["id"], hashlib.sha256(token.encode("ascii")).hexdigest(), now, expires),
        )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires,
        "operator": {
            "operator_id": row["id"],
            "username": row["username"],
            "role": row["role"],
        },
    }


def resolve_operator_session(
    token: str,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    if not token or len(token) > 256:
        return None
    initialize_operator_identity_store(db_path)
    token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    with _connect(db_path) as connection:
        row = connection.execute(
            """SELECT o.id, o.username, o.role, s.expires_at
               FROM nexus_operator_sessions s
               JOIN nexus_operators o ON o.id = s.operator_id
               WHERE s.token_hash = ? AND s.revoked_at IS NULL
                 AND s.expires_at > ? AND o.active = 1""",
            (token_hash, time.time()),
        ).fetchone()
    if row is None:
        return None
    return {
        "operator_id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "expires_at": row["expires_at"],
    }


def revoke_operator_session(token: str, db_path: str | Path | None = None) -> bool:
    if not token or len(token) > 256:
        return False
    initialize_operator_identity_store(db_path)
    token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    with _connect(db_path) as connection:
        cursor = connection.execute(
            """UPDATE nexus_operator_sessions SET revoked_at = ?
               WHERE token_hash = ? AND revoked_at IS NULL""",
            (time.time(), token_hash),
        )
    return cursor.rowcount == 1


def has_operator_accounts(db_path: str | Path | None = None) -> bool:
    """Return whether individual-account authentication has been bootstrapped."""
    initialize_operator_identity_store(db_path)
    with _connect(db_path) as connection:
        return connection.execute(
            "SELECT 1 FROM nexus_operators LIMIT 1"
        ).fetchone() is not None
