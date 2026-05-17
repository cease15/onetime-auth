"""Tests for the optional OpenTelemetry tracing hook."""
from __future__ import annotations

import pytest

from otex.tracing import otel_enabled_from_env


def _otel_available() -> bool:
    try:
        import opentelemetry.instrumentation.fastapi  # noqa: F401
        return True
    except ImportError:
        return False


otel_available = _otel_available()
requires_otel = pytest.mark.skipif(
    not otel_available, reason="OpenTelemetry extras not installed"
)


def test_env_flag_default_off(monkeypatch):
    monkeypatch.delenv("OTEX_OTEL_ENABLE", raising=False)
    assert otel_enabled_from_env() is False


def test_env_flag_on(monkeypatch):
    monkeypatch.setenv("OTEX_OTEL_ENABLE", "1")
    assert otel_enabled_from_env() is True


def test_install_tracing_without_extra_raises_importerror():
    """If the OTel extra isn't installed, install_tracing must raise a
    helpful ImportError rather than failing later in an opaque way."""
    if otel_available:
        pytest.skip("OTel is installed; nothing to assert")
    from fastapi import FastAPI

    from otex.tracing import install_tracing

    with pytest.raises(ImportError, match="otex-server\\[otel\\]"):
        install_tracing(FastAPI())


@requires_otel
def test_install_tracing_attaches_instrumentor(tmp_path):
    from otex.app import create_app
    from otex.tracing import uninstall_tracing

    app = create_app(
        db_path=str(tmp_path / "otex.db"),
        kek_dir=str(tmp_path / "keks"),
        enable_tracing=True,
    )
    assert app.state.tracing_enabled is True
    assert app.state.tracer_provider is not None
    # Clean up so it doesn't leak into other tests.
    uninstall_tracing(app)


@requires_otel
def test_uninstall_tracing_is_idempotent():
    from fastapi import FastAPI
    from otex.tracing import uninstall_tracing

    app = FastAPI()
    uninstall_tracing(app)  # no error even if never installed
    uninstall_tracing(app)
