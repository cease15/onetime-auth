# onetime-auth — Protocol Design (v1, draft)

**Date:** 2026-05-16
**Status:** Draft for implementation
**Scope:** Wire/send protocol + Python reference Broker + multi-language SDK skeletons (Python, TypeScript, Go).

---

## 1. Overview

`onetime-auth` defines a wire protocol and reference implementation for the **single-use exchange of authenticated secrets** between cooperating parties. A central server (the **Broker**) issues opaque, single-use credentials that bind:

- the identity of the **Issuer** who requested the credential,
- the identity of the **Audience** authorized to consume it,
- an optional encrypted **payload** (an arbitrary secret blob — e.g., a database password, API key, or signed token),
- and a short-lived expiration window.

Each credential can be consumed exactly once. Consumption is atomic — concurrent attempts produce **at most one** success. Every successful or failed operation is recorded in a tamper-evident, hash-chained audit log.

The protocol supports two modes via a single endpoint pair:

- **Sealed-envelope mode** (default): the payload is a non-null secret blob delivered to the audience at runtime (the "exchange secrets / runtime injection" use case).
- **Auth-only mode** (degenerate): the payload is null; the credential acts as a one-time proof of hand-off (the "authentication ticket" use case).

## 2. Goals & Non-Goals

### Goals
- Single-use semantics for delivered secrets, enforced atomically.
- Strong identity binding: mTLS for services/CI; JWT for humans.
- Defense in depth against replay, theft-in-transit, and storage compromise.
- Pluggable storage and KMS — fits a laptop or a production cluster.
- Multi-language SDK conformance via shared JSON test vectors.

### Non-Goals
- Replacing OAuth 2.0 / OIDC for user-facing authentication.
- A persistent identity directory or general RBAC engine (delegated to mTLS PKI / OIDC IdP).
- General-purpose secrets storage. `onetime-auth` is a **transient delivery channel**, not a vault.
- Multi-region replication of credentials. Each Broker is a single failure domain by design.

## 3. Roles

| Role | Authenticates as | Calls |
|---|---|---|
| **Issuer** | mTLS or JWT | `POST /v1/exchange` |
| **Broker** | TLS server cert + private KEK | (server) |
| **Audience** | mTLS or JWT | `POST /v1/open` |

Issuer and Audience may be the same entity (e.g., an app generating an injection ticket for its own startup) or distinct entities.

## 4. Endpoints

All endpoints are HTTPS-only. Request and response bodies are JSON (UTF-8). All timestamps are ISO 8601 with offset.

### 4.1 `POST /v1/exchange` — Issuer mints a credential

Request body:
```json
{
  "audience": "https://recipient.example/api",
  "payload": "<base64> or null",
  "payload_kind": "auth | secret | data",
  "ttl_seconds": 300,
  "purpose": "string, 0..256 chars",
  "nonce": "<base64, 16..32 bytes>",
  "issued_at": "2026-05-16T12:00:00Z"
}
```

Response `201 Created`:
```json
{
  "credential": "otex_v1_<id>.<secret>",
  "credential_id": "<UUIDv7>",
  "expires_at": "2026-05-16T12:05:00Z",
  "audience": "https://recipient.example/api"
}
```

The cleartext credential is returned **exactly once**; the Broker stores only a hash. Constraints:

- `ttl_seconds` ∈ [1, 3600].
- `payload_kind` ∈ {`auth`, `secret`, `data`}.
- `auth` mode requires `payload == null`.

### 4.2 `POST /v1/open` — Audience consumes a credential

Request body:
```json
{
  "credential": "otex_v1_...",
  "nonce": "<base64, 16..32 bytes>",
  "presented_at": "2026-05-16T12:01:00Z"
}
```

Response `200 OK`:
```json
{
  "credential_id": "...",
  "audience": "https://recipient.example/api",
  "payload": "<base64> or null",
  "payload_kind": "auth | secret | data",
  "issuer_identity": "CN=svc-a / OIDC sub",
  "purpose": "..."
}
```

Consumption is atomic. Concurrent `POST /v1/open` calls on the same credential produce **exactly one** `200`; all others receive `410 Gone`.

### 4.3 Operational endpoints
- `GET /v1/healthz` — liveness + readiness probes.
- `GET /v1/metrics` — Prometheus exposition format.

## 5. Identity

The Broker MUST authenticate every request.

### 5.1 mTLS (services, CI/CD)
The client presents a TLS certificate signed by the configured CA bundle. The certificate's subject CN (or a designated SAN URI) is the **issuer identity**. The Broker MUST reject expired or revoked certificates and certificates whose CN/SAN is not on the configured allowlist for the requested operation.

### 5.2 JWT bearer (humans, web apps)
The client presents `Authorization: Bearer <jwt>`. The Broker MUST:
- verify the signature against a configured JWKS URL,
- validate `iss`, `aud`, `exp`, `nbf`,
- use `iss + "#" + sub` as the **issuer identity**.

### 5.3 Authorization to audience
Both flows consult a policy: **"Is this issuer permitted to mint credentials for this audience?"** The mechanism is implementation-defined; the reference Broker ships with a YAML policy file (`issuer → audience → allowed`).

## 6. Cryptography

### 6.1 Credential format

```
otex_v1_<id>.<secret>
```

- `<id>`: 128-bit CSPRNG value, base64url-encoded (no padding). Used as the storage key.
- `<secret>`: 256-bit CSPRNG value, base64url-encoded (no padding).
- The literal `.` separator is mandatory; the `otex_v1_` prefix is fixed for protocol version 1.

At rest, the Broker stores **only** `argon2id(secret, salt=id, m=64 MiB, t=3, p=1)`. Comparison on `/v1/open` is constant-time.

### 6.2 Payload envelope

If `payload` is non-null:
1. Generate a 256-bit DEK from a CSPRNG.
2. Encrypt the payload with **AES-256-GCM**: 96-bit random IV, 128-bit tag.
3. **AAD** = canonical JSON serialization of `{credential_id, audience, issuer_identity, payload_kind}`.
4. Wrap the DEK with the current KEK from the KMS adapter.
5. Persist `{iv, ciphertext, tag, kek_id, wrapped_dek}` alongside the credential record.

The AAD binds the payload to a specific credential, audience, and issuer; rebinding fails the GCM tag check.

### 6.3 Replay protection
- `nonce` MUST be ≥ 128 bits from a CSPRNG.
- `issued_at` / `presented_at` MUST fall within ±300 seconds of Broker time.
- The Broker MUST persist seen nonces for at least the credential TTL window and reject duplicates within that window.

### 6.4 Versioning
`otex_v1_` is the protocol version. Future versions (v2+) use a new prefix and may coexist with v1; previously-issued v1 credentials remain valid until their TTL elapses.

## 7. Storage Interface

```python
class CredentialStore(Protocol):
    async def put(record: CredentialRecord, ttl_s: int) -> None
    async def consume(credential_id: str) -> CredentialRecord | None  # atomic
    async def mark_nonce(nonce: bytes, ttl_s: int) -> bool             # True if first time

class KMSAdapter(Protocol):
    async def current_kek_id() -> str
    async def get_kek(kek_id: str) -> bytes
```

### 7.1 Reference drivers
- **RedisStore** — `SET … EX … NX` for put; Lua `GETDEL`-style script for atomic consume; `SET nonce EX ttl NX` for nonce dedup. Production-grade single-region.
- **SQLiteStore** — `BEGIN IMMEDIATE; UPDATE credentials SET used=1 WHERE id=? AND used=0 RETURNING …; COMMIT;`. Single-node only; documented as such.
- **LocalKEK** — KEK in `${XDG_DATA_HOME}/onetime-auth/keks/<id>.bin`. Development use only.
- **KMSStub** — interface-only stub; production deployments plug in AWS KMS, Azure Key Vault, or GCP KMS via this contract.

## 8. Audit Hash Chain

Every operation appends an event:

```json
{
  "seq": 12345,
  "ts": "2026-05-16T12:00:00Z",
  "event": "exchange.issued | open.consumed | open.rejected | open.replay | open.expired",
  "actor": {"type": "mtls | jwt", "id": "CN=svc-a"},
  "audience": "...",
  "credential_id": "...",
  "result": "success | error.replay | error.expired | error.unauthorized | error.unknown",
  "prev_hash": "<sha256 hex>",
  "hash": "<sha256 hex>"
}
```

- `hash` = SHA-256 of canonical JSON of the event with the `hash` field omitted.
- Genesis event at startup uses `prev_hash = "0" * 64`.
- Sinks are pluggable: JSONL stdout, rotating file, syslog.
- A verifier CLI (`otex audit verify <logfile>`) walks the chain and reports the first broken link or success.
- Optional: signed checkpoints at fixed intervals using an offline key (out of scope for v1 reference impl).

## 9. Error Model

All error responses use RFC 7807 Problem Details (`application/problem+json`).

| Status | `type` slug | Meaning |
|---|---|---|
| 400 | `malformed` | Malformed request |
| 401 | `identity-failed` | mTLS or JWT verification failed |
| 403 | `not-authorized` | Issuer not allowed to mint for the requested audience |
| 404 | `not-found` | Credential id unknown |
| 410 | `gone` | Credential already consumed |
| 412 | `replay` | Replay nonce or timestamp out of window |
| 422 | `invalid` | Semantic validation failure (e.g., TTL above max) |
| 503 | `unavailable` | Store or KMS unavailable |

- `404` and `410` MUST take indistinguishable wall-clock time (constant-time code path) so the Broker does not leak existence.
- Response bodies MUST NOT echo the credential, payload, or any audit identifiers.

## 10. Reference Implementation Layout

```
onetime-auth/
├── docs/
│   ├── superpowers/specs/      # design specs (this file)
│   └── spec/                   # generated protocol reference (later)
├── server/                     # Python reference Broker (FastAPI + uvicorn)
│   ├── api/                    # exchange.py, open.py, ops.py
│   ├── identity/               # mtls.py, jwt.py, policy.py
│   ├── mint/                   # credential generation + envelope crypto
│   ├── store/                  # interface + redis_store.py + sqlite_store.py
│   ├── kms/                    # interface + local_kek.py + kms_stub.py
│   └── audit/                  # hash_chain.py + sinks
├── sdk-python/                 # Python SDK
├── sdk-typescript/             # TS SDK
├── sdk-go/                     # Go SDK
└── tests/
    ├── unit/
    ├── integration/
    └── vectors/                # language-neutral conformance fixtures
```

Per-module budget target: **< 500 lines**.

## 11. Testing & Conformance

Three tiers:

1. **Unit** — pure crypto, hash chain, store mocks.
2. **Integration** — Broker against real Redis + SQLite, test PKI, test JWT issuer.
3. **Conformance** — language-neutral JSON test vectors in `tests/vectors/`. Every SDK (Python, TS, Go) consumes the same vectors.

Required adversarial coverage:
- Replay against a consumed credential.
- Audience confusion (AAD mismatch).
- AAD or ciphertext tampering.
- Clock-skew abuse.
- Concurrent `/v1/open` race — exactly one success.
- KMS or store outage handling.

Coverage targets: **90% line, 100% branch** on `mint/`, `identity/`, `audit/`.

## 12. Open Questions

These are deliberately deferred to the implementation plan, not blockers for the spec:

- Should `audience` be a structured object (`{kind, value}`) instead of a free string?
- Should the spec mandate forward secrecy of payloads (delete KEK material after TTL)?
- Should there be a `POST /v1/revoke` endpoint for issued-but-unused credentials?
- Should the SDK require pinning the Broker's TLS certificate (independent of system CA roots)?

## 13. Out of Scope for v1

- Multi-region replication.
- A web admin UI.
- Built-in identity directory (delegate to PKI / OIDC).
- Bulk-issue or bulk-open APIs.
- Streaming payloads larger than 1 MiB.
