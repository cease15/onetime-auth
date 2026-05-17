"""Pluggable credential storage. Ships SQLite + Redis for the reference impl."""
from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Protocol, Union

from .mint import SealedEnvelope


@dataclass
class SweepResult:
    nonces_deleted: int
    credentials_deleted: int


@dataclass
class CredentialRecord:
    credential_id: str  # base64url
    verifier_hash: bytes
    audience: str
    issuer_identity: str
    payload_kind: str  # "auth" | "secret" | "data"
    purpose: str
    envelope: Optional[SealedEnvelope]
    expires_at: float  # unix epoch seconds

    def is_expired(self, now: Optional[float] = None) -> bool:
        return (now if now is not None else time.time()) >= self.expires_at


class CredentialStore(Protocol):
    async def put(self, record: CredentialRecord) -> None: ...
    async def consume(self, credential_id: str) -> Optional[CredentialRecord]: ...
    async def mark_nonce(self, nonce: bytes, ttl_s: int) -> bool: ...
    async def sweep_expired(self, now: Optional[float] = None) -> "SweepResult": ...


class SQLiteStore:
    """Reference SQLite-backed store. Single-node only.

    Atomicity is enforced via BEGIN IMMEDIATE transactions; concurrent
    /open on the same credential produces exactly one success.
    """

    def __init__(self, path: Union[str, Path]):
        self._path = str(path)
        self._lock = asyncio.Lock()
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, isolation_level=None, timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self) -> None:
        conn = self._conn()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS credentials (
                    credential_id TEXT PRIMARY KEY,
                    verifier_hash BLOB NOT NULL,
                    audience TEXT NOT NULL,
                    issuer_identity TEXT NOT NULL,
                    payload_kind TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    envelope_json TEXT,
                    expires_at REAL NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS nonces (
                    nonce BLOB PRIMARY KEY,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_credentials_expires
                    ON credentials (expires_at);
                """
            )
        finally:
            conn.close()

    @staticmethod
    def _envelope_to_json(env: Optional[SealedEnvelope]) -> Optional[str]:
        if env is None:
            return None
        return json.dumps(
            {
                "iv": env.iv.hex(),
                "ciphertext": env.ciphertext.hex(),
                "kek_id": env.kek_id,
                "wrapped_dek": env.wrapped_dek.hex(),
            }
        )

    @staticmethod
    def _envelope_from_json(s: Optional[str]) -> Optional[SealedEnvelope]:
        if s is None:
            return None
        d = json.loads(s)
        return SealedEnvelope(
            iv=bytes.fromhex(d["iv"]),
            ciphertext=bytes.fromhex(d["ciphertext"]),
            kek_id=d["kek_id"],
            wrapped_dek=bytes.fromhex(d["wrapped_dek"]),
        )

    async def put(self, record: CredentialRecord) -> None:
        async with self._lock:
            conn = self._conn()
            try:
                conn.execute(
                    "INSERT INTO credentials "
                    "(credential_id, verifier_hash, audience, issuer_identity, "
                    " payload_kind, purpose, envelope_json, expires_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        record.credential_id,
                        record.verifier_hash,
                        record.audience,
                        record.issuer_identity,
                        record.payload_kind,
                        record.purpose,
                        self._envelope_to_json(record.envelope),
                        record.expires_at,
                    ),
                )
            finally:
                conn.close()

    async def consume(self, credential_id: str) -> Optional[CredentialRecord]:
        async with self._lock:
            conn = self._conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT verifier_hash, audience, issuer_identity, payload_kind, "
                    "purpose, envelope_json, expires_at "
                    "FROM credentials WHERE credential_id = ? AND used = 0",
                    (credential_id,),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return None
                conn.execute(
                    "UPDATE credentials SET used = 1 WHERE credential_id = ?",
                    (credential_id,),
                )
                conn.execute("COMMIT")
                return CredentialRecord(
                    credential_id=credential_id,
                    verifier_hash=row[0],
                    audience=row[1],
                    issuer_identity=row[2],
                    payload_kind=row[3],
                    purpose=row[4],
                    envelope=self._envelope_from_json(row[5]),
                    expires_at=row[6],
                )
            finally:
                conn.close()

    async def mark_nonce(self, nonce: bytes, ttl_s: int) -> bool:
        async with self._lock:
            conn = self._conn()
            try:
                conn.execute(
                    "DELETE FROM nonces WHERE expires_at < ?", (time.time(),)
                )
                try:
                    conn.execute(
                        "INSERT INTO nonces (nonce, expires_at) VALUES (?, ?)",
                        (nonce, time.time() + ttl_s),
                    )
                    return True
                except sqlite3.IntegrityError:
                    return False
            finally:
                conn.close()

    async def sweep_expired(self, now: Optional[float] = None) -> "SweepResult":
        """Delete expired or already-consumed records.

        Returns the count of nonces and credentials deleted. Safe to call
        from a background loop; the per-call cost is one indexed range scan
        on each table.
        """
        cutoff = now if now is not None else time.time()
        async with self._lock:
            conn = self._conn()
            try:
                nonces_deleted = conn.execute(
                    "DELETE FROM nonces WHERE expires_at < ?", (cutoff,)
                ).rowcount
                creds_deleted = conn.execute(
                    "DELETE FROM credentials WHERE used = 1 OR expires_at < ?",
                    (cutoff,),
                ).rowcount
                return SweepResult(
                    nonces_deleted=nonces_deleted,
                    credentials_deleted=creds_deleted,
                )
            finally:
                conn.close()


def _serialize_record(record: CredentialRecord) -> bytes:
    return json.dumps(
        {
            "credential_id": record.credential_id,
            "verifier_hash": record.verifier_hash.hex(),
            "audience": record.audience,
            "issuer_identity": record.issuer_identity,
            "payload_kind": record.payload_kind,
            "purpose": record.purpose,
            "envelope": SQLiteStore._envelope_to_json(record.envelope),
            "expires_at": record.expires_at,
        }
    ).encode("utf-8")


def _deserialize_record(raw: bytes) -> CredentialRecord:
    d = json.loads(raw.decode("utf-8"))
    return CredentialRecord(
        credential_id=d["credential_id"],
        verifier_hash=bytes.fromhex(d["verifier_hash"]),
        audience=d["audience"],
        issuer_identity=d["issuer_identity"],
        payload_kind=d["payload_kind"],
        purpose=d["purpose"],
        envelope=SQLiteStore._envelope_from_json(d["envelope"]),
        expires_at=d["expires_at"],
    )


class RedisStore:
    """Redis-backed credential store. Production-grade single-region.

    Atomicity via GETDEL on consume (Redis 6.2+); SET NX EX for put and nonce mark.
    """

    def __init__(self, redis_client: Any, prefix: str = "otex:"):
        """redis_client must be a redis.asyncio.Redis (or compatible) instance."""
        self._r = redis_client
        self._prefix = prefix

    def _cred_key(self, credential_id: str) -> str:
        return f"{self._prefix}cred:{credential_id}"

    def _nonce_key(self, nonce: bytes) -> str:
        return f"{self._prefix}nonce:{nonce.hex()}"

    async def put(self, record: CredentialRecord) -> None:
        ttl = max(1, int(record.expires_at - time.time()))
        await self._r.set(
            self._cred_key(record.credential_id),
            _serialize_record(record),
            ex=ttl,
            nx=True,
        )

    async def consume(self, credential_id: str) -> Optional[CredentialRecord]:
        raw = await self._r.getdel(self._cred_key(credential_id))
        if raw is None:
            return None
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        return _deserialize_record(raw)

    async def mark_nonce(self, nonce: bytes, ttl_s: int) -> bool:
        result = await self._r.set(
            self._nonce_key(nonce), b"1", ex=ttl_s, nx=True
        )
        return bool(result)

    async def sweep_expired(self, now: Optional[float] = None) -> SweepResult:
        """No-op: Redis evicts expired keys automatically via TTL."""
        return SweepResult(nonces_deleted=0, credentials_deleted=0)
