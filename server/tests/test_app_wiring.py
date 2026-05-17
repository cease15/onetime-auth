"""Tests for create_app() identity wiring and production_identity_chain()."""
from __future__ import annotations

import base64
import os
from datetime import datetime, timezone
from typing import Dict, Optional

import pytest
from fastapi.testclient import TestClient

from otex.app import DEV_MODE_ENV_VAR, create_app, production_identity_chain
from otex.identity import (
    CompositeVerifier,
    DevModeIdentity,
    Identity,
    MTLSHeaderVerifier,
    StaticKeyJWTVerifier,
)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _nonce() -> str:
    return base64.b64encode(os.urandom(16)).decode("ascii")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _exchange_body() -> dict:
    return {
        "audience": "https://recipient.test",
        "payload": None,
        "payload_kind": "auth",
        "ttl_seconds": 60,
        "purpose": "test",
        "nonce": _nonce(),
        "issued_at": _now_iso(),
    }


class _FixedIdentityVerifier:
    """Always returns the same identity, for injection testing."""

    HEADER = "x-custom-injected"

    def __init__(self, ident_id: str = "injected-svc"):
        self._ident_id = ident_id

    async def verify(self, headers: Dict[str, str]) -> Optional[Identity]:
        normalized = {k.lower(): v for k, v in headers.items()}
        if normalized.get(self.HEADER) != "yes":
            return None
        return Identity(kind="custom", id=self._ident_id)


# --------------------------------------------------------------------------
# create_app() defaults
# --------------------------------------------------------------------------


def test_default_create_app_uses_dev_mode_identity(tmp_path):
    """Default app exposes DevModeIdentity on app.state and behaves as such."""
    app = create_app(
        db_path=str(tmp_path / "otex.db"),
        kek_dir=str(tmp_path / "keks"),
    )
    assert isinstance(app.state.identity_verifier, DevModeIdentity)

    client = TestClient(app)

    # No identity header -> 401.
    resp = client.post("/v1/exchange", json=_exchange_body())
    assert resp.status_code == 401

    # With dev header -> 201.
    resp = client.post(
        "/v1/exchange",
        json=_exchange_body(),
        headers={"X-Dev-Identity": "svc-a"},
    )
    assert resp.status_code == 201, resp.text


# --------------------------------------------------------------------------
# create_app() injection
# --------------------------------------------------------------------------


def test_create_app_accepts_custom_identity_verifier(tmp_path):
    """A passed identity_verifier replaces the default DevModeIdentity."""
    verifier = _FixedIdentityVerifier()
    app = create_app(
        db_path=str(tmp_path / "otex.db"),
        kek_dir=str(tmp_path / "keks"),
        identity_verifier=verifier,
    )
    assert app.state.identity_verifier is verifier

    client = TestClient(app)

    # Dev header is no longer wired -> 401.
    resp = client.post(
        "/v1/exchange",
        json=_exchange_body(),
        headers={"X-Dev-Identity": "svc-a"},
    )
    assert resp.status_code == 401

    # Custom header works.
    resp = client.post(
        "/v1/exchange",
        json=_exchange_body(),
        headers={"X-Custom-Injected": "yes"},
    )
    assert resp.status_code == 201, resp.text


# --------------------------------------------------------------------------
# production_identity_chain()
# --------------------------------------------------------------------------


@pytest.fixture
def _no_dev_env(monkeypatch):
    """Ensure OTEX_DEV_MODE is NOT set for the duration of the test."""
    monkeypatch.delenv(DEV_MODE_ENV_VAR, raising=False)


@pytest.fixture
def _dev_env_on(monkeypatch):
    monkeypatch.setenv(DEV_MODE_ENV_VAR, "1")


def _chain_verifiers(chain: CompositeVerifier) -> tuple:
    """Inspect the private verifier tuple. Stable enough for tests."""
    # CompositeVerifier stores verifiers in ._verifiers (see identity.py).
    return chain._verifiers  # type: ignore[attr-defined]


def test_production_chain_mtls_first(_no_dev_env):
    """mtls_enabled=True puts MTLSHeaderVerifier at the head, dev absent."""
    chain = production_identity_chain(mtls_enabled=True)
    verifiers = _chain_verifiers(chain)
    assert isinstance(chain, CompositeVerifier)
    assert len(verifiers) == 1
    assert isinstance(verifiers[0], MTLSHeaderVerifier)


def test_production_chain_excludes_mtls_when_disabled_with_jwt(
    _no_dev_env, rsa_pub_key
):
    """mtls_enabled=False omits the mTLS verifier entirely."""
    jwt_v = StaticKeyJWTVerifier(
        public_key=rsa_pub_key,
        issuer="https://idp.example",
        audience="otex",
    )
    chain = production_identity_chain(mtls_enabled=False, jwt_verifier=jwt_v)
    verifiers = _chain_verifiers(chain)
    assert len(verifiers) == 1
    assert verifiers[0] is jwt_v
    assert not any(isinstance(v, MTLSHeaderVerifier) for v in verifiers)


def test_production_chain_mtls_then_jwt_order(_no_dev_env, rsa_pub_key):
    """When both enabled, mTLS comes before JWT and dev is absent."""
    jwt_v = StaticKeyJWTVerifier(
        public_key=rsa_pub_key,
        issuer="https://idp.example",
        audience="otex",
    )
    chain = production_identity_chain(mtls_enabled=True, jwt_verifier=jwt_v)
    verifiers = _chain_verifiers(chain)
    assert len(verifiers) == 2
    assert isinstance(verifiers[0], MTLSHeaderVerifier)
    assert verifiers[1] is jwt_v
    assert not any(isinstance(v, DevModeIdentity) for v in verifiers)


def test_production_chain_excludes_dev_mode_when_env_unset(_no_dev_env):
    """Without OTEX_DEV_MODE=1, DevModeIdentity is never in the chain."""
    chain = production_identity_chain(mtls_enabled=True)
    verifiers = _chain_verifiers(chain)
    assert not any(isinstance(v, DevModeIdentity) for v in verifiers)


def test_production_chain_includes_dev_mode_when_env_on(_dev_env_on):
    """With OTEX_DEV_MODE=1, DevModeIdentity is appended last."""
    chain = production_identity_chain(mtls_enabled=True)
    verifiers = _chain_verifiers(chain)
    assert any(isinstance(v, DevModeIdentity) for v in verifiers)
    # Dev mode is the LAST resort so it can never override real creds.
    assert isinstance(verifiers[-1], DevModeIdentity)


def test_production_chain_env_value_other_than_1_does_not_enable(monkeypatch):
    """Only the exact string '1' opts in; 'true', 'yes', '0', etc. do not."""
    for value in ("0", "true", "True", "yes", "on", ""):
        monkeypatch.setenv(DEV_MODE_ENV_VAR, value)
        chain = production_identity_chain(mtls_enabled=True)
        verifiers = _chain_verifiers(chain)
        assert not any(isinstance(v, DevModeIdentity) for v in verifiers), (
            f"OTEX_DEV_MODE={value!r} should NOT enable DevModeIdentity"
        )


def test_production_chain_empty_raises(_no_dev_env):
    """No mTLS, no JWT, no dev override -> refuse to build a 401-only broker."""
    with pytest.raises(ValueError, match="empty verifier list"):
        production_identity_chain(mtls_enabled=False, jwt_verifier=None)


# --------------------------------------------------------------------------
# End-to-end: production_identity_chain wired into create_app
# --------------------------------------------------------------------------


def test_production_chain_wired_into_create_app(tmp_path, _no_dev_env):
    """A production chain with mTLS-only rejects dev headers and accepts mTLS."""
    chain = production_identity_chain(mtls_enabled=True)
    app = create_app(
        db_path=str(tmp_path / "otex.db"),
        kek_dir=str(tmp_path / "keks"),
        identity_verifier=chain,
    )
    client = TestClient(app)

    # Dev header rejected -- DevModeIdentity is not in the chain.
    resp = client.post(
        "/v1/exchange",
        json=_exchange_body(),
        headers={"X-Dev-Identity": "svc-a"},
    )
    assert resp.status_code == 401

    # Proper mTLS proxy headers accepted.
    resp = client.post(
        "/v1/exchange",
        json=_exchange_body(),
        headers={
            "X-SSL-Client-Verify": "SUCCESS",
            "X-SSL-Client-S-DN": "CN=svc-a,O=Example",
        },
    )
    assert resp.status_code == 201, resp.text


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------


@pytest.fixture(scope="module")
def rsa_pub_key():
    from cryptography.hazmat.primitives.asymmetric import rsa

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv.public_key()
