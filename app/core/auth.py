"""Role-based bearer authentication for sensitive NEXUS anchor operations."""

import hmac
import os
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)


def _configured_token(name: str) -> str | None:
    """Return a configured token only when it meets the minimum entropy-length policy."""
    token = os.getenv(name, "")
    return token if len(token) >= 32 else None


def require_anchor_role(
    required_role: str,
) -> Callable[
    [Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]],
    str,
]:
    """Build a dependency that accepts analyst or admin credentials as appropriate."""
    if required_role not in {"analyst", "admin"}:
        raise ValueError("Unsupported anchor API role.")

    def authenticate(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    ) -> str:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bearer authentication is required.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        supplied = credentials.credentials
        from app.services.operator_identity import resolve_operator_session

        operator = resolve_operator_session(supplied)
        if operator is not None:
            if operator["role"] == "admin":
                return "admin"
            if required_role == "analyst":
                return "analyst"
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="The operator account does not have the required role.",
            )

        admin_token = _configured_token("NEXUS_ANCHOR_ADMIN_TOKEN")
        analyst_token = _configured_token("NEXUS_ANCHOR_ANALYST_TOKEN")
        if admin_token is None and analyst_token is None:
            from app.services.operator_identity import has_operator_accounts

            if has_operator_accounts():
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Operator session is invalid, revoked, or expired.",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="External anchor API authentication is not configured.",
            )
        if (
            admin_token is not None
            and analyst_token is not None
            and hmac.compare_digest(admin_token, analyst_token)
        ):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Admin and analyst credentials must be different.",
            )

        if admin_token is not None and hmac.compare_digest(supplied, admin_token):
            return "admin"
        if analyst_token is not None and hmac.compare_digest(supplied, analyst_token):
            if required_role == "analyst":
                return "analyst"
        if required_role == "analyst" and admin_token is not None:
            if hmac.compare_digest(supplied, admin_token):
                return "admin"

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The supplied credential does not have the required role.",
        )

    return authenticate



def require_operator_role(
    required_role: str,
) -> Callable[
    [Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]],
    str,
]:
    """Require a live local operator session; static anchor tokens are not accepted."""
    if required_role not in {"analyst", "admin"}:
        raise ValueError("Unsupported operator API role.")

    def authenticate(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    ) -> str:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Operator bearer session is required.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        from app.services.operator_identity import resolve_operator_session

        operator = resolve_operator_session(credentials.credentials)
        if operator is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Operator session is invalid, revoked, or expired.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if operator["role"] == "admin":
            return "admin"
        if required_role == "analyst":
            return "analyst"
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The operator account does not have the required role.",
        )

    return authenticate
