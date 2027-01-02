"""Operator bootstrap, login, logout, and account administration API."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.core.auth import require_anchor_role
from app.core.login_throttle import begin_login_attempt, clear_login_failures
from app.services.operator_identity import (
    bootstrap_first_admin,
    create_operator_account,
    list_operator_accounts,
    login_operator,
    revoke_operator_session,
    update_operator_access,
)

router = APIRouter(prefix="/api/v1/identity", tags=["Operator Identity"])
_bearer = HTTPBearer(auto_error=False)


class BootstrapRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=256)
    bootstrap_token: str = Field(min_length=32, max_length=256)


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class OperatorCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=256)
    role: Literal["admin", "analyst"]


class OperatorAccessRequest(BaseModel):
    role: Literal["admin", "analyst"]
    active: bool


@router.post("/bootstrap", status_code=201)
def bootstrap_identity(request: BootstrapRequest) -> dict[str, object]:
    """Create the first administrator once, using a separate bootstrap secret."""
    try:
        return bootstrap_first_admin(
            request.username, request.password, request.bootstrap_token
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/login")
def login(request: LoginRequest, http_request: Request) -> dict[str, object]:
    """Create an eight-hour bearer session with source-based abuse throttling."""
    source_key = begin_login_attempt(http_request)
    try:
        result = login_operator(request.username, request.password)
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail="Invalid username or password.") from exc
    clear_login_failures(source_key)
    return result


@router.post("/logout")
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> dict[str, bool]:
    """Revoke the caller's current operator session."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Bearer session is required.")
    if not revoke_operator_session(credentials.credentials):
        raise HTTPException(status_code=401, detail="Operator session is invalid or expired.")
    return {"revoked": True}


@router.get("/operators")
def list_operators(
    _: str = Depends(require_anchor_role("admin")),
) -> dict[str, object]:
    """List account metadata without password hashes or session tokens."""
    return list_operator_accounts()


@router.post("/operators", status_code=201)
def create_operator(
    request: OperatorCreateRequest,
    _: str = Depends(require_anchor_role("admin")),
) -> dict[str, object]:
    """Create an analyst or administrator account."""
    try:
        return create_operator_account(request.username, request.password, request.role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.patch("/operators/{operator_id}")
def change_operator_access(
    operator_id: int,
    request: OperatorAccessRequest,
    _: str = Depends(require_anchor_role("admin")),
) -> dict[str, object]:
    """Change an account role or disable it; disabling revokes its sessions."""
    try:
        return update_operator_access(operator_id, request.role, request.active)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="Operator account was not found.") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
