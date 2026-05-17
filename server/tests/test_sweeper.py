"""Tests for the periodic sweep task and store sweep methods."""
from __future__ import annotations

import asyncio
import time

import pytest
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient

from otex.app import create_app
from otex.mint import generate_credential
from otex.store import CredentialRecord, RedisStore, SQLiteStore
from otex.sweeper import _sweep_loop, make_lifespan


# ---- direct store sweep ----


def _record(cred, *, ttl: float, used: bool = False) -> CredentialRecord:
    return CredentialRecord(
        credential_id=cred.id_b64,
        verifier_hash=b"\x00" * 32,
        audience="https://x",
        issuer_identity="svc",
        payload_kind="auth",
        purpose="",
        envelope=None,
        expires_at=time.time() + ttl,
    )


async def test_sqlite_sweep_deletes_expired_nonces(tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    # Two nonces with negative TTL = already expired.
    # mark_nonce already cleans on insert; use direct insertion to simulate
    # accumulated dead rows.
    import sqlite3
    conn = sqlite3.connect(str(tmp_path / "s.db"))
    conn.execute(
        "INSERT INTO nonces (nonce, expires_at) VALUES (?, ?)",
        (b"\x01" * 16, time.time() - 100),
    )
    conn.execute(
        "INSERT INTO nonces (nonce, expires_at) VALUES (?, ?)",
        (b"\x02" * 16, time.time() - 50),
    )
    conn.execute(
        "INSERT INTO nonces (nonce, expires_at) VALUES (?, ?)",
        (b"\x03" * 16, time.time() + 100),  # not yet expired
    )
    conn.commit()
    conn.close()

    result = await store.sweep_expired()
    assert result.nonces_deleted == 2
    assert result.credentials_deleted == 0


async def test_sqlite_sweep_deletes_used_and_expired_credentials(tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    fresh = generate_credential()
    expired = generate_credential()
    used = generate_credential()

    await store.put(_record(fresh, ttl=3600))
    await store.put(_record(expired, ttl=-100))
    await store.put(_record(used, ttl=3600))
    await store.consume(used.id_b64)  # marks used = 1

    result = await store.sweep_expired()
    # expired + used both eligible for deletion; fresh untouched.
    assert result.credentials_deleted == 2

    # Fresh one is still consumable.
    record = await store.consume(fresh.id_b64)
    assert record is not None


async def test_redis_sweep_is_noop():
    store = RedisStore(FakeAsyncRedis())
    result = await store.sweep_expired()
    assert result.nonces_deleted == 0
    assert result.credentials_deleted == 0


# ---- background loop ----


async def test_sweep_loop_runs_until_stop_event(tmp_path):
    store = SQLiteStore(str(tmp_path / "s.db"))
    sweeps = []

    async def on_sweep(result):
        sweeps.append(result)

    stop = asyncio.Event()
    task = asyncio.create_task(
        _sweep_loop(store, interval_s=0.05, on_sweep=on_sweep, stop_event=stop)
    )
    await asyncio.sleep(0.18)  # ~3 ticks
    stop.set()
    await asyncio.wait_for(task, timeout=1.0)
    # At least 2 sweep iterations should have run.
    assert len(sweeps) >= 2


async def test_sweep_loop_survives_store_exception(tmp_path):
    """A flaky sweep shouldn't kill the loop."""

    class FlakyStore:
        calls = 0

        async def sweep_expired(self, now=None):
            FlakyStore.calls += 1
            if FlakyStore.calls == 1:
                raise RuntimeError("transient")
            from otex.store import SweepResult
            return SweepResult(nonces_deleted=0, credentials_deleted=0)

    stop = asyncio.Event()
    task = asyncio.create_task(
        _sweep_loop(FlakyStore(), interval_s=0.05, stop_event=stop)
    )
    await asyncio.sleep(0.18)
    stop.set()
    await asyncio.wait_for(task, timeout=1.0)
    assert FlakyStore.calls >= 2  # survived the first failure


# ---- lifespan integration ----


def test_create_app_starts_and_stops_sweep_task(tmp_path):
    """The FastAPI lifespan should start the sweep task on startup and cancel
    it on shutdown without raising."""
    app = create_app(
        db_path=str(tmp_path / "otex.db"),
        kek_dir=str(tmp_path / "keks"),
        sweep_interval_s=0.05,
    )
    with TestClient(app) as client:
        # TestClient entry triggers lifespan startup.
        client.get("/v1/healthz")
        # The sweep task should be installed.
        assert getattr(app.state, "sweep_task", None) is not None
        assert not app.state.sweep_task.done()
    # TestClient exit triggers lifespan shutdown; task should be done.
    assert app.state.sweep_task.done()


def test_sweep_can_be_disabled(tmp_path):
    app = create_app(
        db_path=str(tmp_path / "otex.db"),
        kek_dir=str(tmp_path / "keks"),
        sweep_enabled=False,
    )
    with TestClient(app):
        # No task should be installed when sweep is disabled.
        assert getattr(app.state, "sweep_task", None) is None
