"""Pytest fixtures for the Broker."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from otex.app import create_app


@pytest.fixture
def app(tmp_path):
    return create_app(
        db_path=str(tmp_path / "otex.db"),
        kek_dir=str(tmp_path / "keks"),
    )


@pytest.fixture
def client(app):
    return TestClient(app)
