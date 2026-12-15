"""Shared fixtures. Tests build their own app with explicit Settings, so the developer's
environment variables (SAFELINK_*) can never change test outcomes."""
import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.security import Settings

API_KEY = "test-key-0123456789-abcdef-0123456789"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in list(__import__("os").environ):
        if name.startswith("SAFELINK_"):
            monkeypatch.delenv(name, raising=False)


@pytest.fixture
def make_client():
    def _make(**overrides) -> TestClient:
        # raise_server_exceptions=False -> we see the real 500 response a user would see
        return TestClient(create_app(Settings(**overrides)), raise_server_exceptions=False)
    return _make


@pytest.fixture
def client(make_client):
    return make_client()


@pytest.fixture
def prod_client(make_client):
    return make_client(env="production", api_key=API_KEY)


@pytest.fixture
def auth():
    return {"X-API-Key": API_KEY}
