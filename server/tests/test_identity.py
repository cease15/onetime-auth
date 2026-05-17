"""Tests for identity verifiers."""
from __future__ import annotations

import time

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from otex.identity import (
    CompositeVerifier,
    DevModeIdentity,
    MTLSHeaderVerifier,
    StaticKeyJWTVerifier,
)


@pytest.fixture(scope="module")
def rsa_keys():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv, priv.public_key()


async def test_dev_mode_identity():
    v = DevModeIdentity()
    ident = await v.verify({"X-Dev-Identity": "svc-a"})
    assert ident is not None
    assert ident.kind == "dev"
    assert ident.id == "svc-a"


async def test_dev_mode_returns_none_when_missing():
    assert await DevModeIdentity().verify({}) is None


async def test_mtls_header_success():
    v = MTLSHeaderVerifier()
    headers = {
        "X-SSL-Client-Verify": "SUCCESS",
        "X-SSL-Client-S-DN": "CN=svc-a,O=Example",
    }
    ident = await v.verify(headers)
    assert ident is not None
    assert ident.kind == "mtls"
    assert ident.id == "CN=svc-a,O=Example"


async def test_mtls_header_failed_verify_rejected():
    v = MTLSHeaderVerifier()
    headers = {
        "X-SSL-Client-Verify": "FAILED",
        "X-SSL-Client-S-DN": "CN=svc-a",
    }
    assert await v.verify(headers) is None


async def test_mtls_header_missing_dn_rejected():
    v = MTLSHeaderVerifier()
    assert await v.verify({"X-SSL-Client-Verify": "SUCCESS"}) is None


async def test_jwt_valid_token(rsa_keys):
    priv, pub = rsa_keys
    v = StaticKeyJWTVerifier(
        public_key=pub, issuer="https://idp.example", audience="otex",
    )
    now = int(time.time())
    token = pyjwt.encode(
        {
            "iss": "https://idp.example",
            "aud": "otex",
            "sub": "user-1",
            "iat": now,
            "exp": now + 60,
        },
        priv,
        algorithm="RS256",
    )
    ident = await v.verify({"Authorization": f"Bearer {token}"})
    assert ident is not None
    assert ident.kind == "jwt"
    assert ident.id == "https://idp.example#user-1"


async def test_jwt_rejects_expired(rsa_keys):
    priv, pub = rsa_keys
    v = StaticKeyJWTVerifier(
        public_key=pub, issuer="https://idp.example", audience="otex",
    )
    now = int(time.time())
    token = pyjwt.encode(
        {
            "iss": "https://idp.example",
            "aud": "otex",
            "sub": "user-1",
            "iat": now - 120,
            "exp": now - 60,
        },
        priv,
        algorithm="RS256",
    )
    assert await v.verify({"Authorization": f"Bearer {token}"}) is None


async def test_jwt_rejects_wrong_audience(rsa_keys):
    priv, pub = rsa_keys
    v = StaticKeyJWTVerifier(
        public_key=pub, issuer="https://idp.example", audience="otex",
    )
    now = int(time.time())
    token = pyjwt.encode(
        {
            "iss": "https://idp.example",
            "aud": "different",
            "sub": "user-1",
            "iat": now,
            "exp": now + 60,
        },
        priv,
        algorithm="RS256",
    )
    assert await v.verify({"Authorization": f"Bearer {token}"}) is None


async def test_jwt_rejects_wrong_issuer(rsa_keys):
    priv, pub = rsa_keys
    v = StaticKeyJWTVerifier(
        public_key=pub, issuer="https://idp.example", audience="otex",
    )
    now = int(time.time())
    token = pyjwt.encode(
        {
            "iss": "https://attacker.example",
            "aud": "otex",
            "sub": "user-1",
            "iat": now,
            "exp": now + 60,
        },
        priv,
        algorithm="RS256",
    )
    assert await v.verify({"Authorization": f"Bearer {token}"}) is None


async def test_jwt_no_auth_header(rsa_keys):
    _, pub = rsa_keys
    v = StaticKeyJWTVerifier(
        public_key=pub, issuer="https://idp.example", audience="otex",
    )
    assert await v.verify({}) is None


async def test_jwt_garbage_token(rsa_keys):
    _, pub = rsa_keys
    v = StaticKeyJWTVerifier(
        public_key=pub, issuer="https://idp.example", audience="otex",
    )
    assert await v.verify({"Authorization": "Bearer not-a-jwt"}) is None


async def test_composite_prefers_first_match(rsa_keys):
    priv, pub = rsa_keys
    jwt_v = StaticKeyJWTVerifier(
        public_key=pub, issuer="https://idp.example", audience="otex",
    )
    composite = CompositeVerifier(MTLSHeaderVerifier(), jwt_v, DevModeIdentity())

    # Falls through to dev when no mTLS or JWT.
    ident = await composite.verify({"X-Dev-Identity": "svc-a"})
    assert ident is not None and ident.kind == "dev"

    # JWT wins over dev when both present (mTLS not satisfied, JWT matches).
    now = int(time.time())
    token = pyjwt.encode(
        {
            "iss": "https://idp.example",
            "aud": "otex",
            "sub": "user-1",
            "iat": now,
            "exp": now + 60,
        },
        priv,
        algorithm="RS256",
    )
    ident = await composite.verify(
        {"Authorization": f"Bearer {token}", "X-Dev-Identity": "svc-a"}
    )
    assert ident is not None and ident.kind == "jwt"

    # mTLS wins over JWT when both satisfied.
    ident = await composite.verify(
        {
            "X-SSL-Client-Verify": "SUCCESS",
            "X-SSL-Client-S-DN": "CN=svc-a",
            "Authorization": f"Bearer {token}",
        }
    )
    assert ident is not None and ident.kind == "mtls"
