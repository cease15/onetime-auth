"""FastAPI application factory."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Optional

from fastapi import FastAPI

from .api import build_router
from .audit import AuditLog, InMemorySink, JSONLFileSink
from .identity import (
    AllowAllPolicy,
    AuthorizationPolicy,
    CompositeVerifier,
    DevModeIdentity,
    IdentityVerifier,
    JWTVerifier,
    MTLSHeaderVerifier,
)
from .kms import LocalKEK
from .observability import install_metrics
from .rate_limit import install_rate_limiter
from .store import SQLiteStore
from .sweeper import make_lifespan


# Env var that gates inclusion of DevModeIdentity in production_identity_chain.
# Defaults to OFF so accidentally calling production_identity_chain() in a
# real deployment never accepts the X-Dev-Identity bypass header.
DEV_MODE_ENV_VAR = "OTEX_DEV_MODE"


def create_app(
    *,
    db_path: Optional[str] = None,
    kek_dir: Optional[str] = None,
    audit_path: Optional[str] = None,
    identity_verifier: Optional[IdentityVerifier] = None,
    policy: Optional[AuthorizationPolicy] = None,
    rate_limit_capacity: float = 60.0,
    rate_limit_refill_per_second: float = 1.0,
    sweep_interval_s: float = 60.0,
    sweep_enabled: bool = True,
    enable_tracing: bool = False,
) -> FastAPI:
    """Build the Broker FastAPI app.

    Args:
        db_path: SQLite path for the credential store.
        kek_dir: Directory for local KEK material.
        audit_path: Optional JSONL file path for the audit log.
        identity_verifier: Identity verifier to mount. Defaults to
            :class:`DevModeIdentity` so tests/dev get a working broker
            with no extra setup. Production callers should pass a real
            verifier (typically built via :func:`production_identity_chain`).
        policy: Authorization policy. Defaults to :class:`AllowAllPolicy`.

    Returns:
        Configured FastAPI app. The wired identity verifier is exposed at
        ``app.state.identity_verifier`` for introspection in tests.
    """
    app = FastAPI(
        title="onetime-auth Broker",
        version="0.1.0",
        lifespan=make_lifespan(interval_s=sweep_interval_s, enabled=sweep_enabled),
    )

    if db_path is None:
        db_path = str(Path(tempfile.gettempdir()) / "otex-dev.db")
    if kek_dir is None:
        kek_dir = str(Path(tempfile.gettempdir()) / "otex-keks")
    if identity_verifier is None:
        identity_verifier = DevModeIdentity()
    if policy is None:
        policy = AllowAllPolicy()

    store = SQLiteStore(db_path)
    kms = LocalKEK(kek_dir)
    sink = JSONLFileSink(audit_path) if audit_path else InMemorySink()
    audit = AuditLog(sink)

    app.state.store = store
    app.state.kms = kms
    app.state.audit = audit
    app.state.audit_sink = sink
    app.state.identity_verifier = identity_verifier
    app.state.policy = policy

    router = build_router(
        store=store,
        kms=kms,
        audit=audit,
        identity=identity_verifier,
        policy=policy,
    )
    app.include_router(router)
    install_metrics(app)
    install_rate_limiter(
        app,
        capacity=rate_limit_capacity,
        refill_per_second=rate_limit_refill_per_second,
    )
    if enable_tracing:
        from .tracing import install_tracing
        install_tracing(app)

    @app.get("/v1/healthz")
    async def healthz() -> dict:
        return {"status": "ok"}

    return app


def create_app_from_env() -> FastAPI:
    """Create the Broker app from OTEX_* environment variables.

    Used as the uvicorn factory entry point in container deployments:

        uvicorn otex.app:create_app_from_env --factory

    Recognized vars:
        OTEX_DB_PATH    -- SQLite credential store path
        OTEX_KEK_DIR    -- Directory holding local KEK material
        OTEX_AUDIT_PATH -- JSONL audit log path (falls back to in-memory)

    Identity wiring is intentionally left to operators: build a verifier with
    :func:`production_identity_chain` and inject it via a custom factory.
    """
    capacity = float(os.environ.get("OTEX_RATE_LIMIT_CAPACITY", "60"))
    refill = float(os.environ.get("OTEX_RATE_LIMIT_REFILL_PER_SECOND", "1"))
    sweep = float(os.environ.get("OTEX_SWEEP_INTERVAL_S", "60"))
    tracing = os.environ.get("OTEX_OTEL_ENABLE") == "1"
    return create_app(
        db_path=os.environ.get("OTEX_DB_PATH"),
        kek_dir=os.environ.get("OTEX_KEK_DIR"),
        audit_path=os.environ.get("OTEX_AUDIT_PATH"),
        rate_limit_capacity=capacity,
        rate_limit_refill_per_second=refill,
        sweep_interval_s=sweep,
        enable_tracing=tracing,
    )


def production_identity_chain(
    *,
    mtls_enabled: bool = True,
    jwt_verifier: Optional[JWTVerifier] = None,
) -> CompositeVerifier:
    """Build a :class:`CompositeVerifier` suitable for production wiring.

    Order of verifiers (first match wins, per CompositeVerifier semantics):

      1. :class:`MTLSHeaderVerifier` -- only if ``mtls_enabled`` is True.
      2. ``jwt_verifier`` -- only if provided.
      3. :class:`DevModeIdentity` -- ONLY if the ``OTEX_DEV_MODE`` env var
         is set to ``"1"``. This is an explicit safety gate: the bypass
         header is never wired in unless an operator deliberately opts in.

    Rationale for the order:
        mTLS is the strongest signal (the reverse proxy completed a real
        client-cert handshake), so it runs first. JWT runs second because
        a workload may present both a service cert AND a user token; the
        cert pins the *workload* identity, which is what we want to audit.
        DevModeIdentity is last (and env-gated) so it can never override
        a real credential.

    Args:
        mtls_enabled: If True, include :class:`MTLSHeaderVerifier` at the
            head of the chain. Set False when no mTLS-terminating proxy
            is in front of the broker.
        jwt_verifier: Pre-configured :class:`JWTVerifier` (JWKS-backed).
            If None, the JWT step is skipped. Pass a verifier configured
            with your IdP's JWKS URL, issuer, and audience.

    Returns:
        A :class:`CompositeVerifier` containing the enabled verifiers in
        the documented order. Callers pass the result to
        :func:`create_app` via ``identity_verifier=``.

    Raises:
        ValueError: If the chain would be empty (no mTLS, no JWT, and
            DevModeIdentity not env-gated on). An empty chain would reject
            every request with 401 and is almost certainly a misconfig.
    """
    verifiers: list[IdentityVerifier] = []
    if mtls_enabled:
        verifiers.append(MTLSHeaderVerifier())
    if jwt_verifier is not None:
        verifiers.append(jwt_verifier)
    if os.environ.get(DEV_MODE_ENV_VAR) == "1":
        verifiers.append(DevModeIdentity())

    if not verifiers:
        raise ValueError(
            "production_identity_chain produced an empty verifier list; "
            "enable mTLS, supply a jwt_verifier, or set OTEX_DEV_MODE=1 "
            "(dev only)."
        )

    return CompositeVerifier(*verifiers)
