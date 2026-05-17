"""Tests for cloud KMS adapters (AWS / Azure / GCP).

Adapters are exercised against minimal fake clients so the cloud SDKs are
not required to run the test suite. The ImportError test only runs when the
respective SDK is not installed in the environment.
"""
from __future__ import annotations

import os

import pytest

from otex.kms_aws import AWSSecretsManagerKEK
from otex.kms_azure import AzureKeyVaultKEK
from otex.kms_gcp import GCPSecretManagerKEK


# ---- helpers ----------------------------------------------------------------


def _hex_kek(n: int = 32) -> str:
    return os.urandom(n).hex()


def _module_installed(*names: str) -> bool:
    """True iff every dotted module name imports without error."""
    for name in names:
        try:
            __import__(name)
        except ImportError:
            return False
    return True


# ---- AWS fake client --------------------------------------------------------


class _FakeAWSClient:
    def __init__(self, secrets: dict):
        self._secrets = secrets

    def get_secret_value(self, SecretId: str):  # noqa: N803 - boto3 signature
        if SecretId not in self._secrets:
            raise KeyError(f"ResourceNotFoundException: {SecretId}")
        return {"SecretString": self._secrets[SecretId]}


# ---- Azure fake client ------------------------------------------------------


class _FakeAzureSecret:
    def __init__(self, value: str):
        self.value = value


class _FakeAzureClient:
    def __init__(self, secrets: dict):
        self._secrets = secrets

    def get_secret(self, name: str):
        if name not in self._secrets:
            raise KeyError(f"ResourceNotFoundError: {name}")
        return _FakeAzureSecret(self._secrets[name])


# ---- GCP fake client --------------------------------------------------------


class _FakeGCPPayload:
    def __init__(self, data: bytes):
        self.data = data


class _FakeGCPResponse:
    def __init__(self, data: bytes):
        self.payload = _FakeGCPPayload(data)


class _FakeGCPClient:
    def __init__(self, secrets: dict):
        self._secrets = secrets

    def access_secret_version(self, request: dict):
        name = request["name"]
        if name not in self._secrets:
            raise KeyError(f"NotFound: {name}")
        return _FakeGCPResponse(self._secrets[name].encode("ascii"))


# ---- AWS tests --------------------------------------------------------------


class TestAWSSecretsManagerKEK:
    async def test_get_kek_happy_path(self):
        hex_kek = _hex_kek()
        client = _FakeAWSClient({"kek/aws/1": hex_kek})
        kms = AWSSecretsManagerKEK("kek/aws/1", client=client)
        assert await kms.current_kek_id() == "kek/aws/1"
        kek = await kms.get_kek("kek/aws/1")
        assert kek == bytes.fromhex(hex_kek)
        assert len(kek) == 32

    async def test_unknown_secret_raises(self):
        client = _FakeAWSClient({})
        kms = AWSSecretsManagerKEK("kek/aws/1", client=client)
        with pytest.raises(KeyError):
            await kms.get_kek("missing")

    async def test_wrong_length_raises_value_error(self):
        # 16 bytes instead of 32
        client = _FakeAWSClient({"short": _hex_kek(16)})
        kms = AWSSecretsManagerKEK("short", client=client)
        with pytest.raises(ValueError, match="expected 32"):
            await kms.get_kek("short")

    @pytest.mark.skipif(
        _module_installed("boto3"),
        reason="boto3 is installed; cannot verify ImportError path",
    )
    def test_import_error_when_sdk_missing(self):
        with pytest.raises(ImportError, match="boto3"):
            AWSSecretsManagerKEK("any")


# ---- Azure tests ------------------------------------------------------------


class TestAzureKeyVaultKEK:
    async def test_get_kek_happy_path(self):
        hex_kek = _hex_kek()
        client = _FakeAzureClient({"kek-az-1": hex_kek})
        kms = AzureKeyVaultKEK("kek-az-1", client=client)
        assert await kms.current_kek_id() == "kek-az-1"
        kek = await kms.get_kek("kek-az-1")
        assert kek == bytes.fromhex(hex_kek)
        assert len(kek) == 32

    async def test_unknown_secret_raises(self):
        client = _FakeAzureClient({})
        kms = AzureKeyVaultKEK("kek-az-1", client=client)
        with pytest.raises(KeyError):
            await kms.get_kek("missing")

    async def test_wrong_length_raises_value_error(self):
        client = _FakeAzureClient({"short": _hex_kek(31)})
        kms = AzureKeyVaultKEK("short", client=client)
        with pytest.raises(ValueError, match="expected 32"):
            await kms.get_kek("short")

    @pytest.mark.skipif(
        _module_installed("azure.keyvault.secrets", "azure.identity"),
        reason="azure SDKs are installed; cannot verify ImportError path",
    )
    def test_import_error_when_sdk_missing(self):
        with pytest.raises(ImportError, match="azure-keyvault-secrets"):
            AzureKeyVaultKEK("any", vault_url="https://example.vault.azure.net")


# ---- GCP tests --------------------------------------------------------------


class TestGCPSecretManagerKEK:
    async def test_get_kek_happy_path(self):
        hex_kek = _hex_kek()
        name = "projects/p/secrets/kek/versions/latest"
        client = _FakeGCPClient({name: hex_kek})
        kms = GCPSecretManagerKEK(name, client=client)
        assert await kms.current_kek_id() == name
        kek = await kms.get_kek(name)
        assert kek == bytes.fromhex(hex_kek)
        assert len(kek) == 32

    async def test_unknown_secret_raises(self):
        client = _FakeGCPClient({})
        kms = GCPSecretManagerKEK("projects/p/secrets/x/versions/1", client=client)
        with pytest.raises(KeyError):
            await kms.get_kek("projects/p/secrets/missing/versions/1")

    async def test_wrong_length_raises_value_error(self):
        name = "projects/p/secrets/short/versions/1"
        client = _FakeGCPClient({name: _hex_kek(8)})
        kms = GCPSecretManagerKEK(name, client=client)
        with pytest.raises(ValueError, match="expected 32"):
            await kms.get_kek(name)

    @pytest.mark.skipif(
        _module_installed("google.cloud.secretmanager"),
        reason="google-cloud-secret-manager is installed; cannot verify ImportError path",
    )
    def test_import_error_when_sdk_missing(self):
        with pytest.raises(ImportError, match="google-cloud-secret-manager"):
            GCPSecretManagerKEK("projects/p/secrets/x/versions/1")
