"""Pluggable KMS adapters. LocalKEK for dev; real KMS plugs into KMSAdapter."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol, Union


class KMSAdapter(Protocol):
    async def current_kek_id(self) -> str: ...
    async def get_kek(self, kek_id: str) -> bytes: ...


class LocalKEK:
    """Filesystem-based KEK store. Development use only."""

    def __init__(self, root: Union[str, Path], current_id: str = "kek-1"):
        self._root = Path(root)
        self._root.mkdir(parents=True, exist_ok=True)
        self._current_id = current_id
        path = self._root / f"{current_id}.bin"
        if not path.exists():
            path.write_bytes(os.urandom(32))

    async def current_kek_id(self) -> str:
        return self._current_id

    async def get_kek(self, kek_id: str) -> bytes:
        path = self._root / f"{kek_id}.bin"
        if not path.exists():
            raise KeyError(f"unknown kek_id: {kek_id}")
        data = path.read_bytes()
        if len(data) != 32:
            raise ValueError(f"kek {kek_id} is not 32 bytes")
        return data
