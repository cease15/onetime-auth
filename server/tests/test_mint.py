"""Unit tests for the mint module."""
from __future__ import annotations

import os

import pytest

from otex import mint


# Use lightweight argon2 params for test speed; real spec is 64 MiB.
TEST_PARAMS = mint.Argon2Params(time_cost=1, memory_cost=8192, parallelism=1)


def test_generate_credential_format():
    c = mint.generate_credential()
    assert c.public.startswith("otex_v1_")
    body = c.public[len("otex_v1_"):]
    assert "." in body
    assert len(c.id_raw) == 16
    assert len(c.secret_raw) == 32


def test_parse_round_trip():
    c = mint.generate_credential()
    parsed = mint.parse_credential(c.public)
    assert parsed.id_raw == c.id_raw
    assert parsed.secret_raw == c.secret_raw


def test_parse_rejects_bad_prefix():
    with pytest.raises(ValueError):
        mint.parse_credential("otex_v2_abc.def")


def test_parse_rejects_missing_separator():
    with pytest.raises(ValueError):
        mint.parse_credential("otex_v1_abcdef")


def test_parse_rejects_short_id():
    with pytest.raises(ValueError):
        mint.parse_credential("otex_v1_AAA.BBB")


def test_verifier_round_trip():
    c = mint.generate_credential()
    h = mint.derive_verifier(c.id_raw, c.secret_raw, TEST_PARAMS)
    assert mint.verify_secret(h, c.id_raw, c.secret_raw, TEST_PARAMS)
    assert not mint.verify_secret(h, c.id_raw, os.urandom(32), TEST_PARAMS)


def test_envelope_round_trip():
    payload = b"secret-database-password-1234567890"
    kek = os.urandom(32)
    env = mint.seal_payload(
        payload, "kek-1", kek,
        credential_id_b64="aaaa",
        audience="https://x",
        issuer_identity="svc-a",
        payload_kind="secret",
    )
    decrypted = mint.open_envelope(
        env, kek,
        credential_id_b64="aaaa",
        audience="https://x",
        issuer_identity="svc-a",
        payload_kind="secret",
    )
    assert decrypted == payload


def test_envelope_rejects_audience_swap():
    """AAD binding — swapping audience must fail GCM tag verification."""
    payload = b"top-secret"
    kek = os.urandom(32)
    env = mint.seal_payload(
        payload, "kek-1", kek,
        credential_id_b64="aaaa",
        audience="https://right",
        issuer_identity="svc-a",
        payload_kind="secret",
    )
    with pytest.raises(Exception):
        mint.open_envelope(
            env, kek,
            credential_id_b64="aaaa",
            audience="https://wrong",
            issuer_identity="svc-a",
            payload_kind="secret",
        )


def test_envelope_rejects_issuer_swap():
    payload = b"top-secret"
    kek = os.urandom(32)
    env = mint.seal_payload(
        payload, "kek-1", kek,
        credential_id_b64="aaaa",
        audience="https://x",
        issuer_identity="svc-a",
        payload_kind="secret",
    )
    with pytest.raises(Exception):
        mint.open_envelope(
            env, kek,
            credential_id_b64="aaaa",
            audience="https://x",
            issuer_identity="svc-b",
            payload_kind="secret",
        )
