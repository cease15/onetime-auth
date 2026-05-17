"""Tests for the Prometheus /v1/metrics endpoint."""
from __future__ import annotations


def test_metrics_endpoint_returns_prometheus_text(client):
    resp = client.get("/v1/metrics")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain")


def test_metrics_records_request_counts(client):
    # Drive some traffic so counters increment.
    client.get("/v1/healthz")
    client.get("/v1/healthz")

    body = client.get("/v1/metrics").text
    assert "otex_requests_total" in body
    # The middleware should have observed at least two /v1/healthz hits.
    assert 'endpoint="/v1/healthz"' in body
    assert "otex_request_duration_seconds" in body


def test_metrics_endpoint_self_excluded(client):
    """The metrics endpoint should not record itself, to keep the series clean."""
    # Touch metrics once to register the series, then read it.
    client.get("/v1/metrics")
    body = client.get("/v1/metrics").text
    assert 'endpoint="/v1/metrics"' not in body
