"""Google Cloud Secret Manager KEK adapter.

Retrieves a hex-encoded 32-byte KEK from GCP Secret Manager. The cloud SDK
(``google-cloud-secret-manager``) is optional; install with
``pip install google-cloud-secret-manager``.
"""
from __future__ import annotations

import asyncio
from typing import Any, Optional


_INSTALL_HINT = (
    "google-cloud-secret-manager is required for GCPSecretManagerKEK; install "
    "with `pip install google-cloud-secret-manager`, or pass a pre-configured "
    "client= to the constructor."
)


class GCPSecretManagerKEK:
    """KMSAdapter backed by GCP Secret Manager.

    ``kek_id`` is the fully-qualified secret version resource name, e.g.
    ``projects/<p>/secrets/<name>/versions/latest``. The stored payload
    must be a hex-encoded 32-byte key.
    """

    def __init__(
        self,
        current_id: str,
        *,
        client: Optional[Any] = None,
    ):
        self._current_id = current_id
        if client is None:
            try:
                from google.cloud import secretmanager  # type: ignore
            except ImportError as exc:  # pragma: no cover - env-dependent
                raise ImportError(_INSTALL_HINT) from exc
            client = secretmanager.SecretManagerServiceClient()
        self._client = client

    async def current_kek_id(self) -> str:
        return self._current_id

    async def get_kek(self, kek_id: str) -> bytes:
        # google-cloud-secret-manager client is sync; offload.
        resp = await asyncio.to_thread(
            self._client.access_secret_version, request={"name": kek_id}
        )
        payload = getattr(resp, "payload", None)
        secret_bytes = getattr(payload, "data", None) if payload else None
        if secret_bytes is None:
            raise KeyError(f"secret {kek_id!r} has no payload")
        text = secret_bytes.decode("ascii").strip()
        data = bytes.fromhex(text)
        if len(data) != 32:
            raise ValueError(
                f"kek {kek_id!r} is {len(data)} bytes, expected 32"
            )
        return data
