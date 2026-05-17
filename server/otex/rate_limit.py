"""In-process token-bucket rate limiter for the Broker.

Keyed by source IP (honoring ``X-Forwarded-For`` from the nginx mTLS proxy).
Health and metrics endpoints are excluded so probes and scrapers never get
throttled.

For horizontal scaling, replace the in-memory bucket with a Redis-backed
counter — the public ``install_rate_limiter`` signature stays the same.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, Dict

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse


# Endpoints that ops infra hits frequently — never throttle these.
EXCLUDED_PATHS = frozenset({"/v1/healthz", "/v1/metrics"})


@dataclass
class _Bucket:
    tokens: float
    last_refill: float


class TokenBucketLimiter:
    """Per-key token bucket. Thread-safe within a single event loop."""

    def __init__(self, capacity: float, refill_per_second: float):
        if capacity <= 0:
            raise ValueError("capacity must be > 0")
        if refill_per_second < 0:
            raise ValueError("refill_per_second must be >= 0")
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self._buckets: Dict[str, _Bucket] = {}
        self._lock = asyncio.Lock()

    async def acquire(self, key: str, cost: float = 1.0) -> bool:
        async with self._lock:
            now = time.monotonic()
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = _Bucket(tokens=self.capacity, last_refill=now)
                self._buckets[key] = bucket
            else:
                elapsed = now - bucket.last_refill
                if elapsed > 0 and self.refill_per_second > 0:
                    bucket.tokens = min(
                        self.capacity,
                        bucket.tokens + elapsed * self.refill_per_second,
                    )
                bucket.last_refill = now
            if bucket.tokens >= cost:
                bucket.tokens -= cost
                return True
            return False


def _client_key(request: Request) -> str:
    """Source identity for rate limiting. Trusts X-Forwarded-For from the proxy."""
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def install_rate_limiter(
    app: FastAPI,
    *,
    capacity: float = 60.0,
    refill_per_second: float = 1.0,
) -> TokenBucketLimiter:
    """Install a per-IP rate-limit middleware on the app.

    Defaults to 60-request burst capacity refilled at 1 token/second
    (= sustained 60 rpm with a 60-request burst). Tune via the env-backed
    kwargs on :func:`otex.app.create_app`.
    """
    limiter = TokenBucketLimiter(
        capacity=capacity,
        refill_per_second=refill_per_second,
    )
    app.state.limiter = limiter

    @app.middleware("http")
    async def _rate_limit_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if request.url.path in EXCLUDED_PATHS:
            return await call_next(request)
        key = _client_key(request)
        if not await limiter.acquire(key):
            return JSONResponse(
                status_code=429,
                content={
                    "type": "about:blank#rate-limit",
                    "title": "rate limit exceeded",
                },
                media_type="application/problem+json",
                headers={"Retry-After": "60"},
            )
        return await call_next(request)

    return limiter
