"""Tests for the hash-chained audit log."""
from __future__ import annotations

from dataclasses import asdict

from otex.audit import AuditLog, InMemorySink, verify_chain


def test_genesis_chain():
    sink = InMemorySink()
    log = AuditLog(sink)
    log.append("exchange.issued", {"type": "dev", "id": "a"}, "success")
    log.append("open.consumed", {"type": "dev", "id": "b"}, "success")

    events = [asdict(e) for e in sink.events]
    ok, broken = verify_chain(events)
    assert ok, broken


def test_tamper_detected():
    sink = InMemorySink()
    log = AuditLog(sink)
    log.append("exchange.issued", {"type": "dev", "id": "a"}, "success")
    log.append("open.consumed", {"type": "dev", "id": "b"}, "success")

    events = [asdict(e) for e in sink.events]
    events[1]["result"] = "tampered"

    ok, broken = verify_chain(events)
    assert not ok
    assert broken == 2
