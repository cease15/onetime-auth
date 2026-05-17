"""Background sweep task — periodically deletes expired/consumed records.

Important because the SQLite store accumulates dead rows otherwise: every
mark_nonce only cleans the row it's about to insert, and consumed credentials
linger in the table until something deletes them. RedisStore's sweep is a
no-op (Redis evicts on TTL natively), but the same task drives both via the
common CredentialStore protocol.
"""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator, Awaitable, Callable, Optional

from fastapi import FastAPI

from .store import CredentialStore, SweepResult


_log = logging.getLogger("otex.sweeper")


SweepCallback = Callable[[SweepResult], Awaitable[None]]


async def _sweep_loop(
    store: CredentialStore,
    interval_s: float,
    on_sweep: Optional[SweepCallback] = None,
    stop_event: Optional[asyncio.Event] = None,
) -> None:
    """Run sweep every interval_s seconds until cancelled or stop_event is set."""
    stop_event = stop_event or asyncio.Event()
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval_s)
            break  # stop requested
        except asyncio.TimeoutError:
            pass
        try:
            result = await store.sweep_expired()
            if on_sweep is not None:
                await on_sweep(result)
            if result.nonces_deleted or result.credentials_deleted:
                _log.info(
                    "sweep deleted %d nonces, %d credentials",
                    result.nonces_deleted,
                    result.credentials_deleted,
                )
        except asyncio.CancelledError:
            raise
        except Exception:  # never crash the loop
            _log.exception("sweep iteration failed")


def make_lifespan(
    interval_s: float,
    enabled: bool = True,
):
    """Build a FastAPI lifespan context that runs the periodic sweep task.

    The store is read from ``app.state.store`` so this works with whatever
    backend ``create_app`` installs.
    """

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if not enabled or interval_s <= 0:
            yield
            return
        stop_event = asyncio.Event()
        task = asyncio.create_task(
            _sweep_loop(app.state.store, interval_s, stop_event=stop_event)
        )
        app.state.sweep_task = task
        try:
            yield
        finally:
            stop_event.set()
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

    return lifespan
