"""Identity verification and authorization policy.

MVP ships DevModeIdentity (X-Dev-Identity header) + AllowAllPolicy.
Real mTLS and JWT verifiers plug in via the IdentityVerifier protocol.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Protocol


@dataclass(frozen=True)
class Identity:
    kind: str  # "mtls" | "jwt" | "dev"
    id: str


class IdentityVerifier(Protocol):
    async def verify(self, headers: Dict[str, str]) -> Optional[Identity]: ...


class DevModeIdentity:
    """Trusts the X-Dev-Identity header. Development use only."""

    HEADER = "x-dev-identity"

    async def verify(self, headers: Dict[str, str]) -> Optional[Identity]:
        normalized = {k.lower(): v for k, v in headers.items()}
        raw = normalized.get(self.HEADER)
        if not raw:
            return None
        return Identity(kind="dev", id=raw)


class AuthorizationPolicy(Protocol):
    async def is_allowed(self, identity: Identity, audience: str) -> bool: ...


class AllowAllPolicy:
    """Stub policy. Real impl loads issuer -> audience allowlist from YAML."""

    async def is_allowed(self, identity: Identity, audience: str) -> bool:
        return True
