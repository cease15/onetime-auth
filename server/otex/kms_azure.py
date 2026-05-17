"""Azure Key Vault KEK adapter.

Retrieves a hex-encoded 32-byte KEK from an Azure Key Vault secret. The cloud
SDKs (``azure-keyvault-secrets`` and ``azure-identity``) are optional; install
with ``pip install azure-keyvault-secrets azure-identity``.
"""
from __future__ import annotations

import asyncio
from typing import Any, Optional


_INSTALL_HINT = (
    "azure-keyvault-secrets and azure-identity are required for "
    "AzureKeyVaultKEK; install with `pip install azure-keyvault-secrets "
    "azure-identity`, or pass a pre-configured client= to the constructor."
)


class AzureKeyVaultKEK:
    """KMSAdapter backed by Azure Key Vault Secrets.

    ``kek_id`` is used as the secret name. The stored secret value must be
    a hex-encoded 32-byte key.
    """

    def __init__(
        self,
        current_id: str,
        *,
        client: Optional[Any] = None,
        vault_url: Optional[str] = None,
    ):
        self._current_id = current_id
        if client is None:
            try:
                from azure.identity import DefaultAzureCredential  # type: ignore
                from azure.keyvault.secrets import SecretClient  # type: ignore
            except ImportError as exc:  # pragma: no cover - env-dependent
                raise ImportError(_INSTALL_HINT) from exc
            if not vault_url:
                raise ValueError("vault_url is required when client is not provided")
            client = SecretClient(
                vault_url=vault_url, credential=DefaultAzureCredential()
            )
        self._client = client

    async def current_kek_id(self) -> str:
        return self._current_id

    async def get_kek(self, kek_id: str) -> bytes:
        # azure SDK client is sync; offload to a worker thread.
        secret = await asyncio.to_thread(self._client.get_secret, kek_id)
        value = getattr(secret, "value", None)
        if value is None:
            raise KeyError(f"secret {kek_id!r} has no value")
        data = bytes.fromhex(value.strip())
        if len(data) != 32:
            raise ValueError(
                f"kek {kek_id!r} is {len(data)} bytes, expected 32"
            )
        return data
