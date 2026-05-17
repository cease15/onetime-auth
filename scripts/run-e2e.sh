#!/usr/bin/env bash
#
# run-e2e.sh — spins up the Broker, runs SDK conformance tests against it,
# and tears down. Used both locally and in CI.
#
# Local:
#   python3 -m venv .venv && .venv/bin/pip install -e ./server
#   ./scripts/run-e2e.sh
#
# CI: same script; the workflow sets up the venv beforehand.

set -euo pipefail

PORT="${OTEX_E2E_PORT:-7801}"
URL="http://localhost:$PORT"
PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENV="${OTEX_E2E_VENV:-$PROJECT_ROOT/.venv}"

if [[ ! -x "$VENV/bin/uvicorn" ]]; then
    echo "no broker venv at $VENV; create one with:"
    echo "  python3 -m venv $VENV && $VENV/bin/pip install -e $PROJECT_ROOT/server"
    exit 1
fi

TMPDIR=$(mktemp -d -t otex-e2e-XXXXXX)
BROKER_PID=""

cleanup() {
    if [[ -n "$BROKER_PID" ]]; then
        kill "$BROKER_PID" 2>/dev/null || true
        wait "$BROKER_PID" 2>/dev/null || true
    fi
    rm -rf "$TMPDIR"
}
trap cleanup EXIT

export OTEX_DB_PATH="$TMPDIR/otex.db"
export OTEX_KEK_DIR="$TMPDIR/keks"
# Generous rate limit so the suite doesn't trip it.
export OTEX_RATE_LIMIT_CAPACITY="500"
export OTEX_RATE_LIMIT_REFILL_PER_SECOND="100"

echo "[+] starting broker on $URL"
cd "$PROJECT_ROOT/server"
"$VENV/bin/uvicorn" otex.app:create_app_from_env --factory \
    --host 127.0.0.1 --port "$PORT" \
    > "$TMPDIR/broker.log" 2>&1 &
BROKER_PID=$!
cd "$PROJECT_ROOT"

# Wait up to 15s for /v1/healthz.
ready=0
for i in $(seq 1 75); do
    if curl -sf "$URL/v1/healthz" >/dev/null 2>&1; then
        echo "[+] broker ready after $((i * 200))ms"
        ready=1
        break
    fi
    sleep 0.2
done
if [[ $ready -ne 1 ]]; then
    echo "[!] broker did not become healthy in 15s"
    cat "$TMPDIR/broker.log" || true
    exit 1
fi

export OTEX_E2E_URL="$URL"

# ---- TS ----
echo
echo "=== TS e2e ==="
(cd "$PROJECT_ROOT/sdk-typescript" \
    && npm install --silent --no-audit --no-fund \
    && npx vitest run tests/e2e.test.ts)

# ---- Go ----
echo
echo "=== Go e2e ==="
(cd "$PROJECT_ROOT/sdk-go" && go test -v -run E2E ./...)

echo
echo "=== E2E PASSED ==="
