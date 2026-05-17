"""Tests for the Redis-backed credential store (using fakeredis)."""
from __future__ import annotations

import time

import pytest
from fakeredis import FakeAsyncRedis

from otex.mint import generate_credential
from otex.store import CredentialRecord, RedisStore


@pytest.fixture
def store():
    return RedisStore(FakeAsyncRedis())


def _make_record(cred, *, ttl: int = 60) -> CredentialRecord:
    return CredentialRecord(
        credential_id=cred.id_b64,
        verifier_hash=b"\x00" * 32,
        audience="https://x",
        issuer_identity="svc-a",
        payload_kind="auth",
        purpose="t",
        envelope=None,
        expires_at=time.time() + ttl,
    )


async def test_put_then_consume(store):
    cred = generate_credential()
    record = _make_record(cred)
    await store.put(record)
    out = await store.consume(cred.id_b64)
    assert out is not None
    assert out.credential_id == record.credential_id
    assert out.audience == record.audience
    assert out.issuer_identity == record.issuer_identity


async def test_consume_burns_credential(store):
    """Second consume on the same credential returns None (single-use)."""
    cred = generate_credential()
    record = _make_record(cred)
    await store.put(record)
    assert await store.consume(cred.id_b64) is not None
    assert await store.consume(cred.id_b64) is None


async def test_consume_missing_returns_none(store):
    assert await store.consume("does-not-exist") is None


async def test_mark_nonce_dedups(store):
    nonce = b"\x01" * 16
    assert await store.mark_nonce(nonce, 60) is True
    assert await store.mark_nonce(nonce, 60) is False


async def test_distinct_nonces_both_succeed(store):
    assert await store.mark_nonce(b"\x01" * 16, 60) is True
    assert await store.mark_nonce(b"\x02" * 16, 60) is True
