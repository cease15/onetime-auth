"""Tamper-evident hash-chained audit log (§8 of the spec)."""
from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Tuple, Union


GENESIS_PREV_HASH = "0" * 64


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    ts: str
    event: str
    actor: Dict[str, str]
    audience: Optional[str]
    credential_id: Optional[str]
    result: str
    prev_hash: str
    hash: str


def _canonical(d: Dict[str, Any]) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"))


def _compute_hash(payload: Dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


class AuditSink(Protocol):
    def write(self, event: AuditEvent) -> None: ...


class JSONLFileSink:
    def __init__(self, path: Union[str, Path]):
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, event: AuditEvent) -> None:
        with self._path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(event), sort_keys=True) + "\n")


class InMemorySink:
    def __init__(self) -> None:
        self.events: List[AuditEvent] = []

    def write(self, event: AuditEvent) -> None:
        self.events.append(event)


class AuditLog:
    def __init__(self, sink: AuditSink):
        self._sink = sink
        self._seq = 0
        self._prev_hash = GENESIS_PREV_HASH
        self._lock = threading.Lock()

    def append(
        self,
        event: str,
        actor: Dict[str, str],
        result: str,
        audience: Optional[str] = None,
        credential_id: Optional[str] = None,
    ) -> AuditEvent:
        with self._lock:
            self._seq += 1
            payload: Dict[str, Any] = {
                "seq": self._seq,
                "ts": datetime.now(timezone.utc).isoformat(),
                "event": event,
                "actor": actor,
                "audience": audience,
                "credential_id": credential_id,
                "result": result,
                "prev_hash": self._prev_hash,
            }
            h = _compute_hash(payload)
            ev = AuditEvent(hash=h, **payload)
            self._prev_hash = h
            self._sink.write(ev)
            return ev


def verify_chain(events: List[Dict[str, Any]]) -> Tuple[bool, Optional[int]]:
    """Return (is_valid, first_broken_seq)."""
    prev = GENESIS_PREV_HASH
    for ev in events:
        if ev.get("prev_hash") != prev:
            return False, ev.get("seq")
        recomputed = _compute_hash({k: v for k, v in ev.items() if k != "hash"})
        if recomputed != ev.get("hash"):
            return False, ev.get("seq")
        prev = ev["hash"]
    return True, None
