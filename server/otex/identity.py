"""Identity verification and authorization policy.

Implements §5 of the spec. Ships:
  - DevModeIdentity (X-Dev-Identity header, dev only)
  - MTLSHeaderVerifier (mTLS via reverse-proxy headers, §5.1)
  - JWTVerifier (bearer JWT via JWKS, §5.2)
  - StaticKeyJWTVerifier (same protocol, in-process public key)
  - CompositeVerifier (try in order, first match wins)
  - AllowAllPolicy (stub; real impl loads YAML)
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Protocol

import httpx
import jwt
from jwt import PyJWK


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


class MTLSHeaderVerifier:
    """Identity from mTLS client cert info forwarded by a reverse proxy (§5.1).

    Expects two headers (set by nginx/envoy after a successful client-cert
    handshake):

      X-SSL-Client-Verify: SUCCESS
      X-SSL-Client-S-DN:   CN=svc-a,O=Example

    The DN string becomes the issuer identity.
    """

    VERIFY_HEADER = "x-ssl-client-verify"
    DN_HEADER = "x-ssl-client-s-dn"

    async def verify(self, headers: Dict[str, str]) -> Optional[Identity]:
        normalized = {k.lower(): v for k, v in headers.items()}
        if normalized.get(self.VERIFY_HEADER) != "SUCCESS":
            return None
        dn = normalized.get(self.DN_HEADER)
        if not dn:
            return None
        return Identity(kind="mtls", id=dn)


class _BaseJWTVerifier:
    """Shared JWT decode logic. Subclasses supply the verification key."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        algorithms: Optional[List[str]] = None,
    ):
        self._issuer = issuer
        self._audience = audience
        self._algorithms = algorithms or ["RS256", "ES256"]

    async def _key_for(self, token: str) -> Optional[Any]:  # pragma: no cover
        raise NotImplementedError

    async def verify(self, headers: Dict[str, str]) -> Optional[Identity]:
        normalized = {k.lower(): v for k, v in headers.items()}
        auth = normalized.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return None
        token = auth[7:].strip()
        if not token:
            return None
        key = await self._key_for(token)
        if key is None:
            return None
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=self._algorithms,
                audience=self._audience,
                issuer=self._issuer,
            )
        except Exception:
            return None
        sub = claims.get("sub")
        if not sub:
            return None
        return Identity(kind="jwt", id=f"{self._issuer}#{sub}")


class JWTVerifier(_BaseJWTVerifier):
    """Verifies bearer JWTs against a JWKS endpoint (§5.2)."""

    def __init__(
        self,
        *,
        jwks_url: str,
        issuer: str,
        audience: str,
        algorithms: Optional[List[str]] = None,
        cache_ttl_s: int = 300,
        http_client: Optional[httpx.AsyncClient] = None,
    ):
        super().__init__(issuer=issuer, audience=audience, algorithms=algorithms)
        self._jwks_url = jwks_url
        self._cache_ttl_s = cache_ttl_s
        self._http = http_client
        self._jwks: Optional[Dict[str, Any]] = None
        self._jwks_fetched: float = 0.0

    async def _get_jwks(self) -> Dict[str, Any]:
        now = time.time()
        if self._jwks is None or (now - self._jwks_fetched) > self._cache_ttl_s:
            client = self._http or httpx.AsyncClient(timeout=5.0)
            close_after = self._http is None
            try:
                resp = await client.get(self._jwks_url)
                resp.raise_for_status()
                self._jwks = resp.json()
                self._jwks_fetched = now
            finally:
                if close_after:
                    await client.aclose()
        return self._jwks  # type: ignore[return-value]

    async def _key_for(self, token: str) -> Optional[Any]:
        try:
            kid = jwt.get_unverified_header(token).get("kid")
        except Exception:
            return None
        if not kid:
            return None
        jwks = await self._get_jwks()
        keys = {k.get("kid"): k for k in jwks.get("keys", [])}
        jwk = keys.get(kid)
        if not jwk:
            return None
        try:
            return PyJWK(jwk).key
        except Exception:
            return None


class StaticKeyJWTVerifier(_BaseJWTVerifier):
    """JWT verifier with a static public key. Useful for tests and single-key setups."""

    def __init__(
        self,
        *,
        public_key: Any,
        issuer: str,
        audience: str,
        algorithms: Optional[List[str]] = None,
    ):
        super().__init__(issuer=issuer, audience=audience, algorithms=algorithms)
        self._public_key = public_key

    async def _key_for(self, token: str) -> Any:
        return self._public_key


class CompositeVerifier:
    """Tries verifiers in order; first non-None identity wins."""

    def __init__(self, *verifiers: IdentityVerifier):
        self._verifiers = verifiers

    async def verify(self, headers: Dict[str, str]) -> Optional[Identity]:
        for v in self._verifiers:
            result = await v.verify(headers)
            if result is not None:
                return result
        return None


class AuthorizationPolicy(Protocol):
    async def is_allowed(self, identity: Identity, audience: str) -> bool: ...


class AllowAllPolicy:
    """Stub policy. Real impl loads issuer -> audience allowlist from YAML."""

    async def is_allowed(self, identity: Identity, audience: str) -> bool:
        return True
