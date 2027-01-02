"""Authenticated API for external evidence-anchor verification and key administration."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.core.auth import require_anchor_role
from app.services.external_evidence_anchor import verify_external_anchor_end_to_end
from app.services.trusted_external_anchor_keys import (
    list_external_anchor_public_keys,
    register_external_anchor_public_key,
    review_external_anchor_public_key,
    revoke_external_anchor_public_key,
)

router = APIRouter(prefix="/api/v1/security/external-anchors", tags=["External Evidence Anchors"])


class ReceiptVerificationRequest(BaseModel):
    """Bounded JSON receipt submitted for end-to-end verification."""

    receipt: dict[str, object]


class PublicKeyRegistrationRequest(BaseModel):
    """Public Ed25519 key registration; activation always requires separate review."""

    key_id: str = Field(min_length=1, max_length=100)
    public_key_b64: str = Field(min_length=1, max_length=128)
    valid_from: str = Field(min_length=20, max_length=40)
    valid_until: str = Field(min_length=20, max_length=40)


class PublicKeyReviewRequest(BaseModel):
    """Admin decision after an independent public-key fingerprint check."""

    outcome: Literal["activate", "reject", "needs_review"]
    review_notes: str = Field(default="", max_length=2000)


class PublicKeyRevocationRequest(BaseModel):
    """Reason for immediately revoking a trusted public key."""

    reason: str = Field(min_length=1, max_length=2000)


@router.post("/cases/{case_id}/verify")
def verify_case_external_anchor(
    case_id: int,
    request: ReceiptVerificationRequest,
    _: str = Depends(require_anchor_role("analyst")),
) -> dict[str, object]:
    """Verify a supplied receipt without returning case contents or evidence payloads."""
    if case_id < 1:
        raise HTTPException(status_code=400, detail="case_id must be a positive integer.")
    try:
        result = verify_external_anchor_end_to_end(case_id, request.receipt)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="Case was not found.") from exc
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Receipt could not be processed.") from exc
    return {
        "available": result.get("available", False),
        "status": result.get("status", "verification_unavailable"),
        "local_integrity_verified": result.get("local_integrity_verified", False),
        "receipt_consistent": result.get("receipt_consistent", False),
        "signature_verified": result.get("signature_verified", False),
        "receipt_authenticated": result.get("receipt_authenticated", False),
        "external_anchor_verified": result.get("external_anchor_verified", False),
        "signature_status": result.get("signature_status", "not_attempted"),
        "signature_algorithm": result.get("signature_algorithm"),
        "signature_key_id": result.get("signature_key_id"),
        "anchor_reference": result.get("anchor_reference"),
        "limitations": result.get("limitations", []),
    }


@router.get("/keys")
def list_external_anchor_keys(
    _: str = Depends(require_anchor_role("admin")),
) -> dict[str, object]:
    """List key fingerprints and trust status without exposing public-key material."""
    return list_external_anchor_public_keys()


@router.post("/keys", status_code=201)
def add_external_anchor_key(
    request: PublicKeyRegistrationRequest,
    _: str = Depends(require_anchor_role("admin")),
) -> dict[str, object]:
    """Register a public key in pending review state."""
    try:
        return register_external_anchor_public_key(
            request.key_id,
            request.public_key_b64,
            request.valid_from,
            request.valid_until,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/keys/{key_id}/review")
def review_external_anchor_key(
    key_id: str,
    request: PublicKeyReviewRequest,
    _: str = Depends(require_anchor_role("admin")),
) -> dict[str, object]:
    """Activate, reject, or return a key to review after out-of-band verification."""
    try:
        return review_external_anchor_public_key(
            key_id,
            request.outcome,
            request.review_notes,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="Public key was not found.") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/keys/{key_id}/revoke")
def revoke_external_anchor_key(
    key_id: str,
    request: PublicKeyRevocationRequest,
    _: str = Depends(require_anchor_role("admin")),
) -> dict[str, object]:
    """Revoke a public key immediately and retain the service audit event."""
    try:
        return revoke_external_anchor_public_key(key_id, request.reason)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="Public key was not found.") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
