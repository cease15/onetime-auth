"""Optional OpenTelemetry tracing for the Broker.

Opt-in: install with the ``[otel]`` extra and call :func:`install_tracing`
(or set ``OTEX_OTEL_ENABLE=1`` and let :func:`create_app` wire it up).

Exporter selection:
  - If ``OTEL_EXPORTER_OTLP_ENDPOINT`` is set, an OTLP/HTTP exporter is used.
  - Otherwise spans go to a no-op exporter (effectively disabled but with
    the FastAPI instrumentor still attached so SDK-style ``tracer.start_span``
    calls in app code don't error).

This module imports OTel lazily so the otex-server package itself does not
require OTel as a hard dependency.
"""
from __future__ import annotations

import os
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from fastapi import FastAPI


OTEL_ENABLE_ENV = "OTEX_OTEL_ENABLE"
OTEL_SERVICE_NAME_ENV = "OTEL_SERVICE_NAME"
OTLP_ENDPOINT_ENV = "OTEL_EXPORTER_OTLP_ENDPOINT"


def otel_enabled_from_env() -> bool:
    return os.environ.get(OTEL_ENABLE_ENV) == "1"


def install_tracing(
    app: "FastAPI",
    *,
    service_name: Optional[str] = None,
    otlp_endpoint: Optional[str] = None,
) -> None:
    """Wire OpenTelemetry tracing onto a FastAPI app.

    Args:
        app: The FastAPI instance to instrument.
        service_name: Service identifier in spans. Falls back to
            ``OTEL_SERVICE_NAME`` env, then ``"otex-broker"``.
        otlp_endpoint: OTLP/HTTP endpoint URL. Falls back to
            ``OTEL_EXPORTER_OTLP_ENDPOINT`` env. If neither is set,
            spans use a no-op processor (instrumentation present but inert).

    Raises:
        ImportError: If the ``[otel]`` extra is not installed.
    """
    try:
        from opentelemetry import trace  # type: ignore[import-not-found]
        from opentelemetry.instrumentation.fastapi import (  # type: ignore[import-not-found]
            FastAPIInstrumentor,
        )
        from opentelemetry.sdk.resources import Resource  # type: ignore[import-not-found]
        from opentelemetry.sdk.trace import TracerProvider  # type: ignore[import-not-found]
        from opentelemetry.sdk.trace.export import (  # type: ignore[import-not-found]
            BatchSpanProcessor,
        )
    except ImportError as e:
        raise ImportError(
            "OpenTelemetry tracing requires the [otel] extra: "
            "pip install 'otex-server[otel]'"
        ) from e

    svc = service_name or os.environ.get(OTEL_SERVICE_NAME_ENV) or "otex-broker"
    endpoint = otlp_endpoint or os.environ.get(OTLP_ENDPOINT_ENV)

    resource = Resource.create({"service.name": svc})
    provider = TracerProvider(resource=resource)

    if endpoint:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import (  # type: ignore[import-not-found]
            OTLPSpanExporter,
        )

        provider.add_span_processor(
            BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint))
        )

    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(
        app,
        excluded_urls="/v1/healthz,/v1/metrics",
    )
    # Expose for tests / introspection.
    app.state.tracer_provider = provider
    app.state.tracing_enabled = True


def uninstall_tracing(app: "FastAPI") -> None:
    """Detach the FastAPI instrumentor. Safe if tracing was never installed."""
    try:
        from opentelemetry.instrumentation.fastapi import (  # type: ignore[import-not-found]
            FastAPIInstrumentor,
        )
    except ImportError:
        return
    try:
        FastAPIInstrumentor.uninstrument_app(app)
    except Exception:
        pass
    app.state.tracing_enabled = False
