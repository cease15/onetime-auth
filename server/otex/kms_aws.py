"""AWS Secrets Manager KEK adapter.

Retrieves a hex-encoded 32-byte KEK from AWS Secrets Manager. The cloud SDK
(``boto3``) is an optional dependency; install with ``pip install boto3``.
"""
from __future__ import annotations

import asyncio
from typing import Any, Optional


_INSTALL_HINT = (
    "boto3 is required for AWSSecretsManagerKEK; install it with "
    "`pip install boto3`, or pass a pre-configured client= to the constructor."
)


class AWSSecretsManagerKEK:
    """KMSAdapter backed by AWS Secrets Manager.

    ``kek_id`` is used as the SecretId (name or ARN). The stored secret
    string must be a hex-encoded 32-byte key.
    """

    def __init__(
        self,
        current_id: str,
        *,
        client: Optional[Any] = None,
        region_name: Optional[str] = None,
    ):
        self._current_id = current_id
        if client is None:
            try:
                import boto3  # type: ignore
            except ImportError as exc:  # pragma: no cover - env-dependent
                raise ImportError(_INSTALL_HINT) from exc
            client = boto3.client("secretsmanager", region_name=region_name)
        self._client = client

    async def current_kek_id(self) -> str:
        return self._current_id

    async def get_kek(self, kek_id: str) -> bytes:
        # boto3 is sync; offload to a worker thread to remain async-friendly.
        resp = await asyncio.to_thread(
            self._client.get_secret_value, SecretId=kek_id
        )
        secret_string = resp.get("SecretString")
        if secret_string is None:
            raise KeyError(f"secret {kek_id!r} has no SecretString")
        data = bytes.fromhex(secret_string.strip())
        if len(data) != 32:
            raise ValueError(
                f"kek {kek_id!r} is {len(data)} bytes, expected 32"
            )
        return data
