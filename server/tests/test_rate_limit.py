"""Tests for the per-IP token-bucket rate limiter."""
from __future__ import annotations

import asyncio
import base64
import os
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from otex.app import create_app
from otex.rate_limit import TokenBucketLimiter


# ---- direct limiter tests ----


async def test_bucket_starts_full_and_drains():
    limiter = TokenBucketLimiter(capacity=3.0, refill_per_second=0.0)
    assert await limiter.acquire("k") is True
    assert await limiter.acquire("k") is True
    assert await limiter.acquire("k") is True
    assert await limiter.acquire("k") is False


async def test_bucket_refills_over_time():
    limiter = TokenBucketLimiter(capacity=2.0, refill_per_second=100.0)
    assert await limiter.acquire("k") is True
    assert await limiter.acquire("k") is True
    assert await limiter.acquire("k") is False
    # Refill: 100 tokens/sec -> 0.02s for 2 tokens.
    await asyncio.sleep(0.05)
    assert await limiter.acquire("k") is True


async def test_bucket_is_keyed_per_caller():
    limiter = TokenBucketLimiter(capacity=1.0, refill_per_second=0.0)
    assert await limiter.acquire("alice") is True
    assert await limiter.acquire("alice") is False
    assert await limiter.acquire("bob") is True


def test_bucket_rejects_invalid_params():
    with pytest.raises(ValueError):
        TokenBucketLimiter(capacity=0, refill_per_second=1)
    with pytest.raises(ValueError):
        TokenBucketLimiter(capacity=1, refill_per_second=-1)


# ---- HTTP middleware tests ----


@pytest.fixture
def burst_client(tmp_path):
    app = create_app(
        db_path=str(tmp_path / "otex.db"),
        kek_dir=str(tmp_path / "keks"),
        rate_limit_capacity=3,
        rate_limit_refill_per_second=0.0,  # drained bucket stays drained
    )
    return TestClient(app)


def _exchange_body(nonce_byte: int):
    return {
        "audience": "https://x",
        "payload": None,
        "payload_kind": "auth",
        "ttl_seconds": 60,
        "purpose": "",
        "nonce": base64.b64encode(bytes([nonce_byte] * 16)).decode("ascii"),
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }


def test_429_after_capacity_exhausted(burst_client):
    headers = {"X-Dev-Identity": "svc"}
    # First 3 requests pass the limiter (validation outcome may vary, but never 429).
    for i in range(3):
        r = burst_client.post("/v1/exchange", json=_exchange_body(i), headers=headers)
        assert r.status_code != 429, f"req {i}: unexpected 429: {r.text}"
    # 4th request is rate-limited.
    r = burst_client.post("/v1/exchange", json=_exchange_body(99), headers=headers)
    assert r.status_code == 429
    body = r.json()
    assert body["type"].endswith("#rate-limit")
    assert "rate limit" in body["title"].lower()
    assert r.headers.get("retry-after") == "60"


def test_healthz_is_not_rate_limited(burst_client):
    # 10 hits to a 3-capacity bucket would normally fail; healthz is excluded.
    for _ in range(10):
        r = burst_client.get("/v1/healthz")
        assert r.status_code == 200


def test_metrics_is_not_rate_limited(burst_client):
    for _ in range(10):
        r = burst_client.get("/v1/metrics")
        assert r.status_code == 200


def test_x_forwarded_for_segments_clients(burst_client):
    """Two distinct X-Forwarded-For values get their own buckets."""
    a_headers = {"X-Dev-Identity": "svc", "X-Forwarded-For": "10.0.0.1"}
    b_headers = {"X-Dev-Identity": "svc", "X-Forwarded-For": "10.0.0.2"}

    for i in range(3):
        r = burst_client.post(
            "/v1/exchange", json=_exchange_body(i), headers=a_headers
        )
        assert r.status_code != 429
    # alice exhausted, but bob's bucket is fresh.
    r = burst_client.post(
        "/v1/exchange", json=_exchange_body(50), headers=a_headers
    )
    assert r.status_code == 429
    r = burst_client.post(
        "/v1/exchange", json=_exchange_body(60), headers=b_headers
    )
    assert r.status_code != 429
