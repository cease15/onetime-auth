# syntax=docker/dockerfile:1.7
#
# Multi-stage Broker image. Final image runs as non-root, no build toolchain.
#
# Build from the project root so the build context can see ./server:
#   docker build -f server/Dockerfile -t otex-broker:dev .

# ---- builder ----
FROM python:3.12-slim AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libffi-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY server/pyproject.toml /build/server/pyproject.toml
COPY server/otex /build/server/otex

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir /build/server


# ---- runtime ----
FROM python:3.12-slim AS runtime

RUN groupadd -r otex && useradd -r -g otex -m -d /home/otex otex \
    && mkdir -p /data \
    && chown -R otex:otex /data

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    OTEX_DB_PATH=/data/otex.db \
    OTEX_KEK_DIR=/data/keks \
    OTEX_AUDIT_PATH=/data/audit.jsonl

WORKDIR /app
USER otex

EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request as u; u.urlopen('http://localhost:8000/v1/healthz').read()" || exit 1

# Bind via the factory so OTEX_* env vars are read at app startup.
CMD ["uvicorn", "otex.app:create_app_from_env", "--factory", "--host", "0.0.0.0", "--port", "8000"]
