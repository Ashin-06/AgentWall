"""Tests for HttpOnly SameSite=Strict cookie auth, CSRF protection, /auth/me, /auth/logout, and WS cookie auth."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import agentwall.auth as auth_mod
import agentwall.main as main_mod
from agentwall.hitl.manager import HITLManager


@pytest.fixture()
def auth_client(monkeypatch):
    """TestClient with authentication enabled and known admin password + JWT secret."""
    monkeypatch.setattr(auth_mod, "AUTH_ENABLED", True)
    monkeypatch.setattr(auth_mod, "JWT_SECRET", "test-cookie-jwt-secret-0123456789abcdef")
    monkeypatch.setattr(main_mod, "AUTH_ENABLED", True)
    monkeypatch.setattr(main_mod, "ADMIN_PASSWORD", "strong-test-admin-pw")
    main_mod.login_attempts.clear()
    with TestClient(main_mod.app) as client:
        yield client


def test_login_sets_httponly_samesite_strict_cookie_and_returns_tokens(auth_client):
    res = auth_client.post("/auth/login", json={"password": "strong-test-admin-pw"})
    assert res.status_code == 200
    body = res.json()
    assert "token" in body
    assert body["access_token"] == body["token"]
    assert body["expires_in"] == auth_mod.JWT_TTL

    set_cookie = res.headers.get("set-cookie", "")
    assert f"{auth_mod.SESSION_COOKIE_NAME}=" in set_cookie
    assert "httponly" in set_cookie.lower()
    assert "samesite=strict" in set_cookie.lower()
    # Local HTTP testserver does not set Secure unless HTTPS or production
    assert "; secure" not in set_cookie.lower()


def test_login_sets_secure_cookie_under_https_or_production(auth_client, monkeypatch):
    res_fwd = auth_client.post(
        "/auth/login",
        json={"password": "strong-test-admin-pw"},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert res_fwd.status_code == 200
    assert "secure" in res_fwd.headers.get("set-cookie", "").lower()

    monkeypatch.setenv("AGENTWALL_ENV", "production")
    res_prod = auth_client.post("/auth/login", json={"password": "strong-test-admin-pw"})
    assert res_prod.status_code == 200
    assert "secure" in res_prod.headers.get("set-cookie", "").lower()


def test_auth_me_and_cookie_read_and_logout_lifecycle(auth_client):
    # Unauthenticated -> 401
    assert auth_client.get("/auth/me").status_code == 401
    assert auth_client.get("/api/sessions").status_code == 401

    # Login sets cookie in TestClient cookie jar
    login_res = auth_client.post("/auth/login", json={"password": "strong-test-admin-pw"})
    assert login_res.status_code == 200
    jwt_token = login_res.json()["token"]

    # Cookie-only GET /auth/me and /api/sessions work without Authorization header
    me = auth_client.get("/auth/me")
    assert me.status_code == 200
    assert me.json()["authenticated"] is True
    assert me.json()["sub"] == "admin"
    assert me.json()["role"] == "admin"

    assert auth_client.get("/api/sessions").status_code == 200

    # Logout without CSRF header or Origin is rejected (403)
    bad_logout = auth_client.post("/auth/logout")
    assert bad_logout.status_code == 403

    # Logout with X-Requested-With: AgentWall clears the cookie
    ok_logout = auth_client.post("/auth/logout", headers={"X-Requested-With": "AgentWall"})
    assert ok_logout.status_code == 200
    assert ok_logout.json() == {"status": "logged_out"}

    # Subsequent cookie-only /auth/me fails with 401
    assert auth_client.get("/auth/me").status_code == 401

    # Bearer JWT still works for API/CLI clients
    bearer_me = auth_client.get("/auth/me", headers={"Authorization": f"Bearer {jwt_token}"})
    assert bearer_me.status_code == 200
    assert bearer_me.json()["sub"] == "admin"


def test_invalid_session_cookie_is_rejected(auth_client):
    auth_client.cookies.set(auth_mod.SESSION_COOKIE_NAME, "not-a-valid-jwt")
    res = auth_client.get("/auth/me")
    assert res.status_code == 401


def test_csrf_enforced_on_cookie_authenticated_mutations(auth_client):
    login_res = auth_client.post("/auth/login", json={"password": "strong-test-admin-pw"})
    assert login_res.status_code == 200
    jwt_token = login_res.json()["token"]

    hitl_token = HITLManager.instance().request(
        {"session_id": "s_csrf", "agent_id": "a", "tool_name": "send_email", "arguments": {"to": "x@y.com"}},
        "needs approval",
    )

    # 1. Cookie mutation with NO Origin, NO Referer, NO X-Requested-With -> 403
    r_missing = auth_client.post(f"/api/hitl/{hitl_token}/approve")
    assert r_missing.status_code == 403
    assert "csrf" in r_missing.json()["detail"].lower()

    # 2. Cookie mutation with cross-origin Origin -> 403 (even if X-Requested-With is set)
    r_cross_origin = auth_client.post(
        f"/api/hitl/{hitl_token}/approve",
        headers={"Origin": "https://evil.example", "X-Requested-With": "AgentWall"},
    )
    assert r_cross_origin.status_code == 403

    # 3. Cookie mutation with cross-origin Referer -> 403
    r_cross_ref = auth_client.post(
        f"/api/hitl/{hitl_token}/approve",
        headers={"Referer": "https://evil.example/phish"},
    )
    assert r_cross_ref.status_code == 403

    # 4. Cookie mutation with same-origin Origin -> 200
    r_same_origin = auth_client.post(
        f"/api/hitl/{hitl_token}/approve",
        headers={"Origin": "http://testserver"},
    )
    assert r_same_origin.status_code == 200
    assert r_same_origin.json()["status"] == "APPROVED"

    # 5. Cookie mutation with same-origin Referer -> succeeds
    hitl_token2 = HITLManager.instance().request(
        {"session_id": "s_csrf2", "agent_id": "a", "tool_name": "send_email", "arguments": {"to": "b@y.com"}},
        "needs approval",
    )
    r_same_ref = auth_client.post(
        f"/api/hitl/{hitl_token2}/deny",
        headers={"Referer": "http://testserver/dashboard"},
    )
    assert r_same_ref.status_code == 200
    assert r_same_ref.json()["status"] == "DENIED"

    # 6. Cookie mutation with X-Requested-With: AgentWall (no Origin/Referer) -> succeeds
    hitl_token3 = HITLManager.instance().request(
        {"session_id": "s_csrf3", "agent_id": "a", "tool_name": "send_email", "arguments": {"to": "c@y.com"}},
        "needs approval",
    )
    r_hdr = auth_client.post(
        f"/api/hitl/{hitl_token3}/approve",
        headers={"X-Requested-With": "AgentWall"},
    )
    assert r_hdr.status_code == 200

    # 7. Bearer token mutation without CSRF headers still works (non-cookie API client)
    hitl_token4 = HITLManager.instance().request(
        {"session_id": "s_csrf4", "agent_id": "a", "tool_name": "send_email", "arguments": {"to": "d@y.com"}},
        "needs approval",
    )
    auth_client.cookies.clear()
    r_bearer = auth_client.post(
        f"/api/hitl/{hitl_token4}/approve",
        headers={"Authorization": f"Bearer {jwt_token}"},
    )
    assert r_bearer.status_code == 200


def test_websocket_accepts_same_origin_cookie_and_rejects_cross_origin_cookie(auth_client):
    login_res = auth_client.post("/auth/login", json={"password": "strong-test-admin-pw"})
    assert login_res.status_code == 200
    jwt_token = login_res.json()["token"]

    # Same-origin cookie WS connects without sending an auth frame
    with auth_client.websocket_connect(
        "/ws/intercept", headers={"Origin": "http://testserver"}
    ) as ws:
        ws.send_text('{"type":"subscribe"}')

    # Cross-origin cookie WS is rejected with close code 4003
    with (
        auth_client.websocket_connect("/ws/intercept", headers={"Origin": "https://evil.example"}) as ws,
        pytest.raises(WebSocketDisconnect) as exc_info,
    ):
        ws.receive_text()
    assert exc_info.value.code == 4003

    # Legacy token-frame WS still works when no cookie is present
    auth_client.cookies.clear()
    with auth_client.websocket_connect("/ws/intercept") as ws:
        ws.send_text(f'{{"type":"auth","token":"{jwt_token}"}}')
        ws.send_text('{"type":"subscribe"}')
