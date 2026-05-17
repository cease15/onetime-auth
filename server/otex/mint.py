"""Credential generation, parsing, hashing, and payload envelope crypto.

Implements §6 of the protocol spec.
"""
from __future__ import annotations

import base64
import hmac
import json
import os
from dataclasses import dataclass
from typing import Any

from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


CREDENTIAL_PREFIX = "otex_v1_"


@dataclass(frozen=True)
class Argon2Params:
    time_cost: int = 3
    memory_cost: int = 65536  # 64 MiB
    parallelism: int = 1
    hash_len: int = 32


DEFAULT_PARAMS = Argon2Params()


def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    pad = (-len(s)) % 4
    return base64.urlsafe_b64decode(s + ("=" * pad))


@dataclass(frozen=True)
class Credential:
    id_raw: bytes  # 16 bytes
    secret_raw: bytes  # 32 bytes

    @property
    def id_b64(self) -> str:
        return b64url_encode(self.id_raw)

    @property
    def secret_b64(self) -> str:
        return b64url_encode(self.secret_raw)

    @property
    def public(self) -> str:
        return f"{CREDENTIAL_PREFIX}{self.id_b64}.{self.secret_b64}"


def generate_credential() -> Credential:
    return Credential(os.urandom(16), os.urandom(32))


def parse_credential(public: str) -> Credential:
    if not public.startswith(CREDENTIAL_PREFIX):
        raise ValueError("invalid credential prefix")
    body = public[len(CREDENTIAL_PREFIX):]
    if "." not in body:
        raise ValueError("invalid credential format")
    id_b64, secret_b64 = body.split(".", 1)
    id_raw = b64url_decode(id_b64)
    secret_raw = b64url_decode(secret_b64)
    if len(id_raw) != 16:
        raise ValueError("invalid credential id length")
    if len(secret_raw) != 32:
        raise ValueError("invalid credential secret length")
    return Credential(id_raw, secret_raw)


def derive_verifier(
    id_raw: bytes,
    secret_raw: bytes,
    params: Argon2Params = DEFAULT_PARAMS,
) -> bytes:
    """argon2id(secret, salt=id) -> 32 bytes stored at rest."""
    return hash_secret_raw(
        secret=secret_raw,
        salt=id_raw,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost,
        parallelism=params.parallelism,
        hash_len=params.hash_len,
        type=Argon2Type.ID,
    )


def verify_secret(
    stored: bytes,
    id_raw: bytes,
    presented: bytes,
    params: Argon2Params = DEFAULT_PARAMS,
) -> bool:
    """Constant-time verify a presented secret against the stored argon2id hash."""
    computed = derive_verifier(id_raw, presented, params)
    return hmac.compare_digest(stored, computed)


# ---- payload envelope (AES-256-GCM with AAD binding) ----


@dataclass(frozen=True)
class SealedEnvelope:
    iv: bytes          # 12 bytes
    ciphertext: bytes  # includes 16-byte GCM tag suffix
    kek_id: str
    wrapped_dek: bytes  # 12-byte IV prefix + wrapped DEK ciphertext


def _canonical_aad(
    credential_id_b64: str,
    audience: str,
    issuer_identity: str,
    payload_kind: str,
) -> bytes:
    return json.dumps(
        {
            "credential_id": credential_id_b64,
            "audience": audience,
            "issuer_identity": issuer_identity,
            "payload_kind": payload_kind,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def seal_payload(
    payload: bytes,
    kek_id: str,
    kek: bytes,
    *,
    credential_id_b64: str,
    audience: str,
    issuer_identity: str,
    payload_kind: str,
) -> SealedEnvelope:
    dek = os.urandom(32)
    iv = os.urandom(12)
    aad = _canonical_aad(credential_id_b64, audience, issuer_identity, payload_kind)
    ct = AESGCM(dek).encrypt(iv, payload, aad)

    kek_iv = os.urandom(12)
    wrapped = AESGCM(kek).encrypt(kek_iv, dek, kek_id.encode())
    wrapped_dek = kek_iv + wrapped

    return SealedEnvelope(iv=iv, ciphertext=ct, kek_id=kek_id, wrapped_dek=wrapped_dek)


def open_envelope(
    envelope: SealedEnvelope,
    kek: bytes,
    *,
    credential_id_b64: str,
    audience: str,
    issuer_identity: str,
    payload_kind: str,
) -> bytes:
    kek_iv = envelope.wrapped_dek[:12]
    wrapped = envelope.wrapped_dek[12:]
    dek = AESGCM(kek).decrypt(kek_iv, wrapped, envelope.kek_id.encode())

    aad = _canonical_aad(credential_id_b64, audience, issuer_identity, payload_kind)
    return AESGCM(dek).decrypt(envelope.iv, envelope.ciphertext, aad)
