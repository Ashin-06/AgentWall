"""Metrics auth, constant-time API keys, login-attempt eviction, WebSocket auth, read-only static root."""
import json
import time

import pytest
from starlette.websockets import WebSocketDisconnect

from agentwall import main

KEY = "hardening-test-key-0123456789abcdef01234"


@pytest.fixture
def auth_on(monkeypatch):
    monkeypatch.setattr("agentwall.auth.AUTH_ENABLED", True)
    monkeypatch.setattr("agentwall.auth.API_KEYS", {KEY})


def test_metrics_requires_auth(client, auth_on):
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": f"Bearer {KEY}"}).status_code == 200
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_api_key_check(auth_on):
    from agentwall.auth import valid_api_key
    assert valid_api_key(KEY) and not valid_api_key(KEY[:-1]) and not valid_api_key("")


def test_stale_login_attempts_are_evicted(client):
    main.login_attempts.clear()
    main.login_attempts["10.0.0.9"] = [time.time() - 120]
    client.post("/auth/login", json={"password": "wrong"})
    assert "10.0.0.9" not in main.login_attempts
    assert len(main.login_attempts) == 1  # the test client's own failure


def test_websocket_accepts_without_auth_when_disabled(client):
    with client.websocket_connect("/ws/intercept"):
        _wait_for(lambda: main.active_connections)
    _wait_for(lambda: not main.active_connections)


def test_websocket_auth_message(client, auth_on):
    admin_token = client.post("/auth/login", json={"password": "test_admin"}).json()["token"]
    client.cookies.clear()  # exercise first-message token auth, not the login cookie
    with client.websocket_connect("/ws/intercept") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": admin_token}))
        _wait_for(lambda: main.active_connections)
    for token in ("not-valid", KEY):  # alerts cover every agent, so an agent's key is refused too
        with client.websocket_connect("/ws/intercept") as ws:
            ws.send_text(json.dumps({"type": "auth", "token": token}))
            with pytest.raises(WebSocketDisconnect):
                ws.receive_text()


def test_root_without_dashboard_build_writes_nothing(client, tmp_path, monkeypatch):
    monkeypatch.setattr(main, "final_static_path", str(tmp_path))
    r = client.get("/")
    assert r.status_code == 200 and "Dashboard build not found" in r.text
    assert list(tmp_path.iterdir()) == []


def _wait_for(cond, timeout=2.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return
        time.sleep(0.02)
    raise AssertionError("condition not met")


class _FakeRedis:
    """Two RateLimiter instances sharing this object behave like two replicas sharing Redis."""
    def __init__(self):
        self.data = {}

    def pipeline(self):
        outer, ops = self, []

        class P:
            def incr(self, k):
                ops.append(("incr", k))

            def expire(self, k, s):
                ops.append(("expire", k))

            def execute(self):
                out = []
                for op, k in ops:
                    if op == "incr":
                        outer.data[k] = outer.data.get(k, 0) + 1
                        out.append(outer.data[k])
                    else:
                        out.append(True)
                return out
        return P()


def test_rate_limit_is_shared_across_replicas():
    """AW-06: an agent cannot double its budget by alternating between two instances."""
    from agentwall.layer1.rate_limiter import RateLimiter, SharedCounter
    shared = SharedCounter(_FakeRedis())
    a = RateLimiter({"calls_per_second": 10, "calls_per_minute": 1000}, shared=shared)
    b = RateLimiter({"calls_per_second": 10, "calls_per_minute": 1000}, shared=shared)
    results = [(a if i % 2 else b).check({"agent_id": "x"})["blocked"] for i in range(20)]
    assert results.count(False) <= 11  # one window boundary at most; two local buckets would allow 20


def test_ready_reports_components(client):
    """AW-09: /ready checks the database, the audit writer and the intent policy."""
    r = client.get("/ready")
    body = r.json()
    assert r.status_code == 200 and body["ready"]
    assert set(body["checks"]) == {"database", "audit_writer", "intent_policy"}


def test_ready_fails_when_audit_writer_stops(client):
    from agentwall.audit.write_queue import DBWriteQueue
    q = DBWriteQueue.get()
    task, q._task = q._task, None
    try:
        r = client.get("/ready")
        assert r.status_code == 503 and r.json()["checks"]["audit_writer"] == "not running"
    finally:
        q._task = task


def test_session_events_are_paginated(client):
    """AW-10: bounded pages with an `after` cursor."""
    for i in range(5):
        client.post("/intercept", json={"session_id": "page", "agent_id": "a", "call_id": f"c{i}",
                                        "tool_name": "list_directory", "arguments": {"path": "."}})
    first = client.get("/api/sessions/page?limit=2").json()
    assert len(first) == 2
    rest = client.get(f"/api/sessions/page?limit=10&after={first[-1]['ts']}").json()
    assert len(rest) == 3 and rest[0]["ts"] > first[-1]["ts"]
    assert client.get("/api/sessions/page?limit=5000").status_code == 422
