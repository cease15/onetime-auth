"""FastAPI application factory."""
from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Optional

from fastapi import FastAPI

from .api import build_router
from .audit import AuditLog, InMemorySink, JSONLFileSink
from .identity import AllowAllPolicy, DevModeIdentity
from .kms import LocalKEK
from .store import SQLiteStore


def create_app(
    *,
    db_path: Optional[str] = None,
    kek_dir: Optional[str] = None,
    audit_path: Optional[str] = None,
) -> FastAPI:
    app = FastAPI(title="onetime-auth Broker", version="0.1.0")

    if db_path is None:
        db_path = str(Path(tempfile.gettempdir()) / "otex-dev.db")
    if kek_dir is None:
        kek_dir = str(Path(tempfile.gettempdir()) / "otex-keks")

    store = SQLiteStore(db_path)
    kms = LocalKEK(kek_dir)
    sink = JSONLFileSink(audit_path) if audit_path else InMemorySink()
    audit = AuditLog(sink)

    app.state.store = store
    app.state.kms = kms
    app.state.audit = audit
    app.state.audit_sink = sink

    router = build_router(
        store=store,
        kms=kms,
        audit=audit,
        identity=DevModeIdentity(),
        policy=AllowAllPolicy(),
    )
    app.include_router(router)

    @app.get("/v1/healthz")
    async def healthz() -> dict:
        return {"status": "ok"}

    return app
