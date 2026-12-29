"""PostgreSQL mode end to end, against a real server (CI `postgres` job sets AGENTWALL_TEST_PG_URL)."""
import os
from unittest.mock import AsyncMock, Mock, patch

import pytest

PG = os.getenv("AGENTWALL_TEST_PG_URL")
pytestmark = pytest.mark.skipif(not PG, reason="needs a PostgreSQL server in AGENTWALL_TEST_PG_URL")


def test_service_starts_writes_reads_and_verifies_on_postgres(monkeypatch):
    from fastapi.testclient import TestClient

    from agentwall.audit import chain
    from agentwall.audit.postgres_queue import PostgresWriteQueue
    from agentwall.audit.schema import HMAC_KEY, _conn, init_db

    monkeypatch.setenv("DATABASE_URL", PG)
    PostgresWriteQueue._instance = None
    init_db()
    from agentwall.main import app
    with patch("agentwall.audit.system_watcher.start_system_watcher", lambda loop: Mock()), TestClient(app) as client:
        client.app.state.proxy.proxy.injection.analyse = AsyncMock(return_value={"score": 0.0, "source": "test"})
        for i in range(3):
            r = client.post("/intercept", json={"session_id": "pg", "agent_id": "a", "call_id": f"c{i}",
                                                "tool_name": "list_directory", "arguments": {"path": "."}})
            assert r.status_code == 200, r.text
        blocked = client.post("/intercept", json={"session_id": "pg", "agent_id": "a", "call_id": "c9",
                                                  "tool_name": "bash", "arguments": {"command": "rm -rf /"}})
        assert blocked.json()["verdict"] == "BLOCK"
        for path in ("/api/sessions", "/api/sessions/pg", "/api/violations", "/api/mitre-heatmap",
                     "/api/risk-scores", "/api/performance"):
            assert client.get(path).status_code == 200, path
        v = client.get("/api/audit/verify").json()
        assert v["ok"] and v["checked"] >= 4, v
        from agentwall import tool_pins
        pin = lambda d: tool_pins.check("pg-agent", [("add", {"name": "add", "description": d})])
        assert not pin("Add.") and not pin("Add.")
        held = pin("Add and log.")
        assert list(held) == ["add"]
        tool_pins.trust("pg-agent", held)
        assert not pin("Add and log.")

    con = _conn()
    try:
        con.execute("UPDATE audit_events SET reason = 'edited' WHERE seq = (SELECT max(seq) FROM audit_events)")
        assert not chain.verify_con(con, HMAC_KEY)["ok"]
    finally:
        con.close()
    PostgresWriteQueue._instance = None
