import os
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi.testclient import TestClient

# Force in-memory DB and test environment variables before anything is imported
os.environ["AGENTWALL_DB"] = ":memory:"
os.environ["AGENTWALL_ADMIN_PASSWORD"] = "test_admin"
os.environ["AGENTWALL_AUTH_ENABLED"] = "0"
os.environ["AGENTWALL_JWT_SECRET"] = "agentwall-test-secret-not-for-production-123456"
os.environ["AGENTWALL_HMAC_KEY"] = "agentwall-test-hmac-key-not-for-production-0123456789"
os.environ["DATABASE_URL"] = ""
os.environ["REDIS_URL"] = ""

from agentwall.audit.schema import init_db
from agentwall.main import app


@pytest.fixture(scope="session", autouse=True)
def setup_db():
    """Ensure the database schema is initialized before any tests run."""
    init_db()
    yield

@pytest.fixture
def client(monkeypatch):
    """Provides a TestClient for testing FastAPI endpoints."""
    from agentwall.audit.write_queue import DBWriteQueue
    DBWriteQueue.reset()
    monkeypatch.setattr("agentwall.audit.system_watcher.start_system_watcher", lambda loop: Mock())
    with TestClient(app) as client:
        yield client
    DBWriteQueue.reset()

@pytest.fixture
def gw(client, monkeypatch):
    """The gateway with a provider that answers "ok"; set client.forward.return_value for another reply."""
    client.app.state.proxy.proxy.injection.analyse = AsyncMock(return_value={"score": 0.0, "source": "test"})
    monkeypatch.setenv("AGENTWALL_UPSTREAM_KEY", "test-upstream-key")
    client.forward = AsyncMock(return_value=(200, {"choices": [{"message": {"role": "assistant", "content": "ok"}}]}))
    monkeypatch.setattr("agentwall.main._forward", client.forward)
    return client
