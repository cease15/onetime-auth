"""End-to-end protocol tests via FastAPI TestClient."""
from __future__ import annotations

import base64
import os
from datetime import datetime, timezone


ISSUER_HEADERS = {"X-Dev-Identity": "svc-issuer"}
AUDIENCE_HEADERS = {"X-Dev-Identity": "svc-audience"}


def _nonce() -> str:
    return base64.b64encode(os.urandom(16)).decode("ascii")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _exchange_body(payload_kind: str = "auth", payload=None):
    return {
        "audience": "https://recipient.test",
        "payload": payload,
        "payload_kind": payload_kind,
        "ttl_seconds": 60,
        "purpose": "test",
        "nonce": _nonce(),
        "issued_at": _now_iso(),
    }


def test_health(client):
    assert client.get("/v1/healthz").status_code == 200


def test_exchange_then_open_secret(client):
    payload = base64.b64encode(b"hello-secret").decode("ascii")
    issue = client.post(
        "/v1/exchange",
        json=_exchange_body("secret", payload),
        headers=ISSUER_HEADERS,
    )
    assert issue.status_code == 201, issue.text
    body = issue.json()
    credential = body["credential"]
    assert credential.startswith("otex_v1_")

    opened = client.post(
        "/v1/open",
        json={"credential": credential, "nonce": _nonce(), "presented_at": _now_iso()},
        headers=AUDIENCE_HEADERS,
    )
    assert opened.status_code == 200, opened.text
    data = opened.json()
    assert data["payload_kind"] == "secret"
    assert base64.b64decode(data["payload"]) == b"hello-secret"
    assert data["audience"] == "https://recipient.test"
    assert data["issuer_identity"] == "svc-issuer"


def test_double_open_returns_404(client):
    """Second /open on the same credential is rejected (atomic burn)."""
    issue = client.post(
        "/v1/exchange", json=_exchange_body("auth"), headers=ISSUER_HEADERS
    )
    assert issue.status_code == 201
    credential = issue.json()["credential"]

    r1 = client.post(
        "/v1/open",
        json={"credential": credential, "nonce": _nonce(), "presented_at": _now_iso()},
        headers=AUDIENCE_HEADERS,
    )
    assert r1.status_code == 200

    r2 = client.post(
        "/v1/open",
        json={"credential": credential, "nonce": _nonce(), "presented_at": _now_iso()},
        headers=AUDIENCE_HEADERS,
    )
    assert r2.status_code == 404


def test_auth_mode_no_payload(client):
    issue = client.post(
        "/v1/exchange", json=_exchange_body("auth"), headers=ISSUER_HEADERS
    )
    assert issue.status_code == 201
    opened = client.post(
        "/v1/open",
        json={
            "credential": issue.json()["credential"],
            "nonce": _nonce(),
            "presented_at": _now_iso(),
        },
        headers=AUDIENCE_HEADERS,
    )
    assert opened.status_code == 200
    assert opened.json()["payload"] is None
    assert opened.json()["payload_kind"] == "auth"


def test_missing_identity_returns_401(client):
    resp = client.post("/v1/exchange", json=_exchange_body("auth"))
    assert resp.status_code == 401


def test_auth_kind_with_payload_is_422(client):
    body = _exchange_body("auth", base64.b64encode(b"x").decode("ascii"))
    resp = client.post("/v1/exchange", json=body, headers=ISSUER_HEADERS)
    assert resp.status_code == 422


def test_secret_kind_without_payload_is_422(client):
    body = _exchange_body("secret", None)
    resp = client.post("/v1/exchange", json=body, headers=ISSUER_HEADERS)
    assert resp.status_code == 422


def test_replay_nonce_on_exchange(client):
    body = _exchange_body("auth")
    r1 = client.post("/v1/exchange", json=body, headers=ISSUER_HEADERS)
    assert r1.status_code == 201
    r2 = client.post("/v1/exchange", json=body, headers=ISSUER_HEADERS)
    assert r2.status_code == 412


def test_garbage_credential_returns_404(client):
    resp = client.post(
        "/v1/open",
        json={
            "credential": "otex_v1_garbage.garbage",
            "nonce": _nonce(),
            "presented_at": _now_iso(),
        },
        headers=AUDIENCE_HEADERS,
    )
    assert resp.status_code == 404
