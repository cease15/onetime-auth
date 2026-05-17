"""HTTP API for /v1/exchange and /v1/open (§4 of the spec)."""
from __future__ import annotations

import base64
import re
import time
from datetime import datetime, timezone
from typing import Dict, Optional

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field


_FRACTIONAL_SECONDS_RE = re.compile(r"\.(\d{1,9})")


def _normalize_iso8601(s: str) -> str:
    """Make an ISO 8601 timestamp parseable by datetime.fromisoformat.

    Python 3.9-3.10 reject Z suffix and fractional seconds longer than 6
    digits. We rewrite ``Z`` to ``+00:00`` and clamp fractional precision to
    microseconds. Other SDKs (notably Go's RFC3339Nano) emit nanoseconds.
    """
    s = s.replace("Z", "+00:00")
    return _FRACTIONAL_SECONDS_RE.sub(
        lambda m: "." + m.group(1)[:6].ljust(6, "0"), s, count=1,
    )

from . import mint
from .audit import AuditLog
from .identity import (
    AuthorizationPolicy,
    Identity,
    IdentityVerifier,
)
from .kms import KMSAdapter
from .store import CredentialRecord, CredentialStore


MAX_TTL_SECONDS = 3600
TIMESTAMP_SKEW_SECONDS = 300
NONCE_DEDUP_TTL_SECONDS = 600


class ExchangeRequest(BaseModel):
    audience: str = Field(min_length=1, max_length=2048)
    payload: Optional[str] = None  # base64
    payload_kind: str = Field(pattern="^(auth|secret|data)$")
    ttl_seconds: int = Field(ge=1, le=MAX_TTL_SECONDS)
    purpose: str = Field(default="", max_length=256)
    nonce: str = Field(min_length=22)  # base64 of >=16 bytes
    issued_at: str


class ExchangeResponse(BaseModel):
    credential: str
    credential_id: str
    expires_at: str
    audience: str


class OpenRequest(BaseModel):
    credential: str
    nonce: str = Field(min_length=22)
    presented_at: str


class OpenResponse(BaseModel):
    credential_id: str
    audience: str
    payload: Optional[str]
    payload_kind: str
    issuer_identity: str
    purpose: str


def _problem(code: int, slug: str, title: str) -> HTTPException:
    return HTTPException(
        status_code=code,
        detail={"type": f"about:blank#{slug}", "title": title},
    )


def _check_timestamp(iso_ts: str, now: float) -> None:
    try:
        ts = datetime.fromisoformat(_normalize_iso8601(iso_ts)).timestamp()
    except Exception:
        raise _problem(400, "malformed", "invalid timestamp")
    if abs(now - ts) > TIMESTAMP_SKEW_SECONDS:
        raise _problem(412, "replay", "timestamp out of window")


def _decode_nonce(s: str) -> bytes:
    try:
        nonce = base64.b64decode(s, validate=True)
    except Exception:
        raise _problem(400, "malformed", "invalid nonce encoding")
    if len(nonce) < 16:
        raise _problem(400, "malformed", "nonce too short")
    return nonce


def _actor(ident: Identity) -> Dict[str, str]:
    return {"type": ident.kind, "id": ident.id}


def build_router(
    *,
    store: CredentialStore,
    kms: KMSAdapter,
    audit: AuditLog,
    identity: IdentityVerifier,
    policy: AuthorizationPolicy,
) -> APIRouter:
    router = APIRouter(prefix="/v1")

    async def _authn(request: Request) -> Identity:
        ident = await identity.verify(dict(request.headers))
        if ident is None:
            raise _problem(401, "identity-failed", "identity verification failed")
        return ident

    @router.post(
        "/exchange",
        response_model=ExchangeResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def exchange(req: ExchangeRequest, request: Request) -> ExchangeResponse:
        ident = await _authn(request)

        if not await policy.is_allowed(ident, req.audience):
            audit.append(
                "exchange.issued", _actor(ident), "error.unauthorized",
                audience=req.audience,
            )
            raise _problem(403, "not-authorized", "issuer not authorized for audience")

        nonce_bytes = _decode_nonce(req.nonce)
        now = time.time()
        _check_timestamp(req.issued_at, now)

        if not await store.mark_nonce(nonce_bytes, NONCE_DEDUP_TTL_SECONDS):
            audit.append(
                "exchange.issued", _actor(ident), "error.replay",
                audience=req.audience,
            )
            raise _problem(412, "replay", "nonce already seen")

        if req.payload_kind == "auth" and req.payload is not None:
            raise _problem(422, "invalid",
                           "payload must be null when payload_kind=auth")
        if req.payload_kind != "auth" and req.payload is None:
            raise _problem(422, "invalid",
                           "payload required when payload_kind != auth")

        cred = mint.generate_credential()
        verifier = mint.derive_verifier(cred.id_raw, cred.secret_raw)

        envelope = None
        if req.payload is not None:
            try:
                payload_bytes = base64.b64decode(req.payload, validate=True)
            except Exception:
                raise _problem(400, "malformed", "invalid payload encoding")
            kek_id = await kms.current_kek_id()
            kek = await kms.get_kek(kek_id)
            envelope = mint.seal_payload(
                payload_bytes, kek_id, kek,
                credential_id_b64=cred.id_b64,
                audience=req.audience,
                issuer_identity=ident.id,
                payload_kind=req.payload_kind,
            )

        record = CredentialRecord(
            credential_id=cred.id_b64,
            verifier_hash=verifier,
            audience=req.audience,
            issuer_identity=ident.id,
            payload_kind=req.payload_kind,
            purpose=req.purpose,
            envelope=envelope,
            expires_at=now + req.ttl_seconds,
        )
        await store.put(record)
        audit.append(
            "exchange.issued", _actor(ident), "success",
            audience=req.audience, credential_id=cred.id_b64,
        )

        return ExchangeResponse(
            credential=cred.public,
            credential_id=cred.id_b64,
            expires_at=datetime.fromtimestamp(
                record.expires_at, tz=timezone.utc
            ).isoformat(),
            audience=req.audience,
        )

    @router.post("/open", response_model=OpenResponse)
    async def open_(req: OpenRequest, request: Request) -> OpenResponse:
        ident = await _authn(request)
        nonce_bytes = _decode_nonce(req.nonce)
        now = time.time()
        _check_timestamp(req.presented_at, now)

        if not await store.mark_nonce(nonce_bytes, NONCE_DEDUP_TTL_SECONDS):
            audit.append("open.replay", _actor(ident), "error.replay")
            raise _problem(412, "replay", "nonce already seen")

        try:
            cred = mint.parse_credential(req.credential)
        except ValueError:
            audit.append("open.rejected", _actor(ident), "error.unknown")
            raise _problem(404, "not-found", "credential not found")

        record = await store.consume(cred.id_b64)
        if record is None:
            audit.append(
                "open.rejected", _actor(ident), "error.unknown",
                credential_id=cred.id_b64,
            )
            raise _problem(404, "not-found", "credential not found")

        if record.is_expired(now):
            audit.append(
                "open.expired", _actor(ident), "error.expired",
                credential_id=cred.id_b64, audience=record.audience,
            )
            raise _problem(410, "gone", "credential expired")

        if not mint.verify_secret(record.verifier_hash, cred.id_raw, cred.secret_raw):
            audit.append(
                "open.rejected", _actor(ident), "error.unauthorized",
                credential_id=cred.id_b64,
            )
            raise _problem(404, "not-found", "credential not found")

        payload_b64 = None
        if record.envelope is not None:
            kek = await kms.get_kek(record.envelope.kek_id)
            try:
                payload_bytes = mint.open_envelope(
                    record.envelope, kek,
                    credential_id_b64=record.credential_id,
                    audience=record.audience,
                    issuer_identity=record.issuer_identity,
                    payload_kind=record.payload_kind,
                )
            except Exception:
                audit.append(
                    "open.rejected", _actor(ident), "error.unauthorized",
                    credential_id=cred.id_b64,
                )
                raise _problem(503, "unavailable", "decryption failed")
            payload_b64 = base64.b64encode(payload_bytes).decode("ascii")

        audit.append(
            "open.consumed", _actor(ident), "success",
            credential_id=cred.id_b64, audience=record.audience,
        )
        return OpenResponse(
            credential_id=record.credential_id,
            audience=record.audience,
            payload=payload_b64,
            payload_kind=record.payload_kind,
            issuer_identity=record.issuer_identity,
            purpose=record.purpose,
        )

    return router
