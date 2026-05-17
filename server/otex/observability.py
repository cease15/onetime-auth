"""Prometheus metrics for the Broker.

Exposes /v1/metrics in the standard Prometheus text format. Installs a
request-timing middleware that records per-endpoint counters and histograms.
"""
from __future__ import annotations

import time
from typing import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Histogram,
    generate_latest,
)


REQUESTS_TOTAL = Counter(
    "otex_requests_total",
    "Total HTTP requests to the Broker.",
    ["endpoint", "status_code"],
)
REQUEST_LATENCY = Histogram(
    "otex_request_duration_seconds",
    "Broker HTTP request duration in seconds.",
    ["endpoint"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)
CREDENTIALS_ISSUED = Counter(
    "otex_credentials_issued_total",
    "Single-use credentials minted, by payload_kind.",
    ["payload_kind"],
)
CREDENTIALS_OPENED = Counter(
    "otex_credentials_opened_total",
    "Single-use credentials redeemed, by outcome.",
    ["outcome"],  # success | not_found | expired | replay | unauthorized
)


def install_metrics(app: FastAPI) -> None:
    """Install /v1/metrics + a per-request timing middleware on the app."""

    @app.middleware("http")
    async def _metrics_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        endpoint = request.url.path
        # Avoid recording the metrics endpoint itself to keep cardinality clean.
        if endpoint == "/v1/metrics":
            return await call_next(request)

        start = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            duration = time.perf_counter() - start
            REQUEST_LATENCY.labels(endpoint=endpoint).observe(duration)
            REQUESTS_TOTAL.labels(
                endpoint=endpoint, status_code=str(status_code)
            ).inc()

    @app.get("/v1/metrics", include_in_schema=False)
    async def _metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
