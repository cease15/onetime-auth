# onetime-auth

Single-use credential exchange protocol and reference Broker.

`onetime-auth` mints opaque, single-use credentials that bind an **issuer**
identity, an **audience** identity, and an optional encrypted **payload**.
Each credential can be consumed exactly once — concurrent attempts produce
at most one success. Every operation is recorded in a tamper-evident,
hash-chained audit log.

Two modes via a single endpoint pair:

- **Sealed envelope** (default): payload is delivered to the audience at
  runtime — e.g., a database password or short-lived API token.
- **Auth-only** (degenerate): no payload; the credential is a one-time
  proof of authorized hand-off.

The full design is at
[`docs/superpowers/specs/2026-05-16-onetime-auth-protocol-design.md`](docs/superpowers/specs/2026-05-16-onetime-auth-protocol-design.md).

## Status

Reference implementation. Not yet versioned for external use.

| Component | What | Tests |
|---|---|---|
| Python Broker (FastAPI) | `/v1/exchange`, `/v1/open`, `/v1/healthz`, `/v1/metrics` | 85 pass, 2 skipped |
| Python SDK | `BrokerClient.exchange()` / `.open()` | included in broker suite |
| TypeScript SDK | `BrokerClient`, `parseCredential` | 5 conformance + 4 E2E |
| Go SDK | `BrokerClient`, `ParseCredential` | 4 conformance + 4 E2E |

## Quick start

### Local Python broker

```bash
python3 -m venv .venv
.venv/bin/pip install -e ./server[test]
cd server && ../.venv/bin/python -m pytest
.venv/bin/uvicorn otex.app:create_app --factory --host 127.0.0.1 --port 8000
```

Talk to it (dev-mode identity):

```bash
curl -H "X-Dev-Identity: my-service" http://localhost:8000/v1/healthz
```

### Docker stack with mTLS

```bash
./scripts/gen-dev-certs.sh     # generate CA + server + example client cert
docker compose up --build      # broker + redis + nginx (mTLS terminator)

curl --cacert nginx/certs/ca.crt \
     --cert   nginx/certs/client.crt \
     --key    nginx/certs/client.key \
     https://localhost:8443/v1/healthz
```

### Kubernetes (Helm)

```bash
helm install otex deploy/helm/onetime-auth \
    --set image.repository=ghcr.io/you/otex-broker \
    --set image.tag=0.1.0
```

Inspect the rendered manifests first:

```bash
helm template otex deploy/helm/onetime-auth | less
```

## Architecture

```
Issuer  ──POST /v1/exchange──▶  Broker  ──┐
                                          ├─▶ Audit log (hash-chained)
Audience ──POST /v1/open────▶  Broker  ───┘
                                  │
                                  ├─▶ CredentialStore  (SQLite | Redis)
                                  ├─▶ KMSAdapter       (Local | AWS SM | Azure KV | GCP SM)
                                  └─▶ IdentityVerifier (mTLS via headers | JWT | DevMode)
```

The Broker is stateless except for its pluggable backends. Horizontal
scaling is "more brokers behind a load balancer + shared Redis."

## Endpoints (v1)

| Method | Path             | Purpose                                             |
|--------|------------------|-----------------------------------------------------|
| POST   | `/v1/exchange`   | Issuer mints a one-time credential                  |
| POST   | `/v1/open`       | Audience consumes the credential (atomic burn)      |
| GET    | `/v1/healthz`    | Liveness/readiness                                  |
| GET    | `/v1/metrics`    | Prometheus metrics                                  |

## Identity model

The Broker authenticates every request. Three verifier implementations ship:

- **`MTLSHeaderVerifier`** — reads `X-SSL-Client-Verify: SUCCESS` and
  `X-SSL-Client-S-DN` from a reverse proxy that terminates mTLS (nginx,
  envoy, ingress controllers). The included `nginx/nginx.conf` is wired
  for exactly this.
- **`JWTVerifier`** — bearer JWT against a JWKS endpoint (`iss`, `aud`,
  `exp`, `nbf` verified). `StaticKeyJWTVerifier` is the single-key variant
  for tests.
- **`DevModeIdentity`** — `X-Dev-Identity` request header. Dev only.
  `production_identity_chain()` only includes it when `OTEX_DEV_MODE=1`.

`CompositeVerifier` chains verifiers; first match wins. Default order:
mTLS → JWT → (DevMode if env-gated).

## Configuration (env vars)

| Variable                            | Default      | Effect                                          |
|-------------------------------------|--------------|-------------------------------------------------|
| `OTEX_DB_PATH`                      | tempdir      | SQLite credential store path                    |
| `OTEX_KEK_DIR`                      | tempdir      | Local KEK directory                             |
| `OTEX_AUDIT_PATH`                   | in-memory    | JSONL audit log path                            |
| `OTEX_RATE_LIMIT_CAPACITY`          | `60`         | Burst capacity per source IP                    |
| `OTEX_RATE_LIMIT_REFILL_PER_SECOND` | `1`          | Sustained rate (tokens/s) per source IP         |
| `OTEX_SWEEP_INTERVAL_S`             | `60`         | Background sweep cadence (expired records)      |
| `OTEX_DEV_MODE`                     | unset        | When `"1"`, allows `DevModeIdentity` in prod chain |
| `OTEX_OTEL_ENABLE`                  | unset        | When `"1"`, install OTel tracing (needs `[otel]` extra) |
| `OTEL_EXPORTER_OTLP_ENDPOINT`       | unset        | OTLP/HTTP collector URL                         |

## Security defaults

- AES-256-GCM payload envelope with AAD bound to
  `{credential_id, audience, issuer_identity, payload_kind}`.
  Rebinding fails the GCM tag.
- argon2id verifier hashing for at-rest credentials
  (`m=64 MiB, t=3, p=1`). Constant-time comparison on `/v1/open`.
- Single-use enforced atomically via SQLite `BEGIN IMMEDIATE` /
  Redis `GETDEL` (6.2+).
- Replay protection: 16-byte CSPRNG nonce + `±300s` clock window.
- 404 and 410 take indistinguishable wall-clock time so the broker
  doesn't leak credential existence.
- All errors RFC 7807 Problem Details.
- Tamper-evident hash-chained audit log; `otex_audit_total` Prometheus
  counter records every event.

## Development

```bash
# Python tests (broker + SDK + adapters)
.venv/bin/python -m pytest server/tests/ -v

# TS conformance + typecheck
cd sdk-typescript && npx tsc --noEmit && npm test

# Go conformance
cd sdk-go && go vet ./... && go test ./...

# End-to-end: broker + TS + Go round-trip against live broker
./scripts/run-e2e.sh
```

CI (`.github/workflows/ci.yml`) runs all four jobs (`python`, `typescript`,
`go`, `e2e`) on every push.

## Repo layout

```
.
├── docs/superpowers/specs/   # design spec (source of truth)
├── server/                   # Python FastAPI broker + tests
│   └── otex/
│       ├── api.py            # /v1/exchange + /v1/open routes
│       ├── app.py            # FastAPI factory, env-var wiring
│       ├── mint.py           # credential gen, argon2id, AES-GCM envelope
│       ├── store.py          # CredentialStore + SQLite + Redis backends
│       ├── kms.py            # KMSAdapter + LocalKEK
│       ├── kms_{aws,azure,gcp}.py  # cloud secret-store adapters (opt-in)
│       ├── identity.py       # mTLS / JWT / DevMode verifiers
│       ├── audit.py          # hash-chained audit log
│       ├── observability.py  # Prometheus metrics
│       ├── rate_limit.py     # token-bucket rate limiter
│       ├── sweeper.py        # background expired-record sweep
│       └── tracing.py        # optional OpenTelemetry
├── sdk-python/               # Python SDK
├── sdk-typescript/           # TS SDK + vitest
├── sdk-go/                   # Go SDK + go test
├── tests/vectors/            # cross-SDK conformance vectors
├── deploy/helm/onetime-auth/ # Helm chart
├── nginx/nginx.conf          # mTLS terminator for docker-compose
├── scripts/                  # gen-dev-certs.sh, run-e2e.sh
├── docker-compose.yml        # broker + redis + nginx
├── server/Dockerfile         # multi-stage broker image
└── .github/workflows/ci.yml  # CI: python + ts + go + e2e
```
