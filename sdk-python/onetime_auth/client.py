"""onetime-auth Python client SDK."""
from __future__ import annotations

import base64
import os
from datetime import datetime, timezone
from typing import Optional

import httpx
from pydantic import BaseModel


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _fresh_nonce() -> str:
    return _b64(os.urandom(16))


class ExchangeResult(BaseModel):
    credential: str
    credential_id: str
    expires_at: str
    audience: str


class OpenResult(BaseModel):
    credential_id: str
    audience: str
    payload: Optional[bytes]
    payload_kind: str
    issuer_identity: str
    purpose: str


class BrokerClient:
    """Synchronous client for the onetime-auth Broker.

    Identity is conveyed via the X-Dev-Identity header for now (dev mode).
    Real deployments will use mTLS or a JWT bearer; the constructor will
    grow optional ``client_cert`` and ``jwt`` parameters in v2.
    """

    def __init__(
        self,
        base_url: str,
        identity: str,
        *,
        timeout: float = 10.0,
        client: Optional[httpx.Client] = None,
    ):
        self._base_url = base_url.rstrip("/")
        self._headers = {"X-Dev-Identity": identity}
        self._client = client or httpx.Client(timeout=timeout)

    def exchange(
        self,
        audience: str,
        *,
        payload: Optional[bytes] = None,
        payload_kind: str = "auth",
        ttl_seconds: int = 300,
        purpose: str = "",
    ) -> ExchangeResult:
        body = {
            "audience": audience,
            "payload": _b64(payload) if payload is not None else None,
            "payload_kind": payload_kind,
            "ttl_seconds": ttl_seconds,
            "purpose": purpose,
            "nonce": _fresh_nonce(),
            "issued_at": _now_iso(),
        }
        r = self._client.post(
            f"{self._base_url}/v1/exchange", json=body, headers=self._headers
        )
        r.raise_for_status()
        return ExchangeResult.model_validate(r.json())

    def open(self, credential: str) -> OpenResult:
        body = {
            "credential": credential,
            "nonce": _fresh_nonce(),
            "presented_at": _now_iso(),
        }
        r = self._client.post(
            f"{self._base_url}/v1/open", json=body, headers=self._headers
        )
        r.raise_for_status()
        data = r.json()
        payload = (
            base64.b64decode(data["payload"]) if data.get("payload") else None
        )
        return OpenResult(
            credential_id=data["credential_id"],
            audience=data["audience"],
            payload=payload,
            payload_kind=data["payload_kind"],
            issuer_identity=data["issuer_identity"],
            purpose=data["purpose"],
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "BrokerClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
