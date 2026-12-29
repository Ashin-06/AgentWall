"""Tests for per-agent scopes & budgets and cryptographically bound HITL approvals + Slack/Telegram webhooks."""

from __future__ import annotations

import time
from unittest.mock import AsyncMock, Mock

from agentwall.budgets import AgentBudgetManager, BudgetSpec
from agentwall.hitl.manager import HITLManager, arg_binding_hash
from agentwall.hitl.notifiers import (
    ApprovalNotification,
    SlackApprovalNotifier,
    TelegramApprovalNotifier,
    dispatch_approval_notifications,
)


def test_agent_budget_call_and_outbound_and_cost_limits():
    mgr = AgentBudgetManager()
    mgr.configure(
        "coding_bot",
        BudgetSpec(
            max_calls_per_session=3,
            max_outbound_calls=1,
            max_cost_usd=0.05,
            default_call_cost_usd=0.02,
            allowed_tools=["read_file", "write_file", "http_get", "send_email"],
            denied_tools=["send_email"],
            allowed_roots=["/workspace"],
        ),
    )

    # Denied tool blocked immediately (takes precedence over allowed_tools)
    r_deny = mgr.check_and_consume({"agent_id": "coding_bot", "session_id": "s1", "tool_name": "send_email", "arguments": {}})
    assert not r_deny["allowed"] and r_deny["code"] == "TOOL_DENIED"

    # Unlisted tool blocked by allowlist
    r_unlisted = mgr.check_and_consume({"agent_id": "coding_bot", "session_id": "s1", "tool_name": "bash", "arguments": {}})
    assert not r_unlisted["allowed"] and r_unlisted["code"] == "TOOL_NOT_ALLOWED"

    # Write outside allowed_roots blocked
    r_root = mgr.check_and_consume({"agent_id": "coding_bot", "session_id": "s1", "tool_name": "write_file", "arguments": {"path": "/tmp/x.txt"}})
    assert not r_root["allowed"] and r_root["code"] == "ROOT_SCOPE_EXCEEDED"

    # 1st outbound call permitted ($0.02)
    r1 = mgr.check_and_consume({"agent_id": "coding_bot", "session_id": "s1", "tool_name": "http_get", "arguments": {"url": "https://a.com"}})
    assert r1["allowed"]

    # 2nd outbound call blocked by max_outbound_calls=1
    r2 = mgr.check_and_consume({"agent_id": "coding_bot", "session_id": "s1", "tool_name": "http_get", "arguments": {"url": "https://b.com"}})
    assert not r2["allowed"] and r2["code"] == "MAX_OUTBOUND_EXCEEDED"

    # 2nd call overall (read_file) permitted ($0.04)
    r3 = mgr.check_and_consume({"agent_id": "coding_bot", "session_id": "s1", "tool_name": "read_file", "arguments": {"path": "/workspace/a.py"}})
    assert r3["allowed"]

    # 3rd call would cost $0.06 > max_cost_usd $0.05 -> BLOCK
    r4 = mgr.check_and_consume({"agent_id": "coding_bot", "session_id": "s1", "tool_name": "read_file", "arguments": {"path": "/workspace/b.py"}})
    assert not r4["allowed"] and r4["code"] == "MAX_COST_EXCEEDED"


def test_agent_budget_enforced_in_proxy_endpoint(client):
    client.app.state.proxy.proxy.injection.analyse = AsyncMock(return_value={"score": 0.0, "source": "test"})
    AgentBudgetManager.instance().configure("budget_agent", BudgetSpec(max_calls_per_session=1))

    r1 = client.post(
        "/intercept",
        json={"session_id": "bs1", "agent_id": "budget_agent", "call_id": "c1", "tool_name": "list_files", "arguments": {"path": "/tmp/work"}},
    )
    assert r1.status_code == 200 and r1.json()["verdict"] != "BLOCK"

    r2 = client.post(
        "/intercept",
        json={"session_id": "bs1", "agent_id": "budget_agent", "call_id": "c2", "tool_name": "list_files", "arguments": {"path": "/tmp/work"}},
    )
    assert r2.status_code == 200 and r2.json()["verdict"] == "BLOCK"
    assert "max_calls_per_session" in r2.json()["reason"]


def test_hitl_bound_approval_expiry_tampering_and_replay():
    mgr = HITLManager(notifiers=[])
    call = {
        "session_id": "s_hitl",
        "agent_id": "finance_bot",
        "tool_name": "transfer_money",
        "arguments": {"to": "alice@corp.com", "amount": 100},
    }

    # 1. Strict TTL expiry: expired token cannot be decided or consumed
    expired_tok = mgr.request(call, reason="high value", ttl=0.01)
    time.sleep(0.03)
    assert mgr.decide(expired_tok, True) is False
    assert mgr.consume(expired_tok, call) is False

    # 2. Cryptographic argument binding + single-use replay protection
    tok = mgr.request(call, reason="high value", ttl=60.0)
    pending = [p for p in mgr.pending() if p["token"] == tok]
    assert len(pending) == 1
    assert pending[0]["arg_hash"] == arg_binding_hash(
        "finance_bot", "transfer_money", call["arguments"], session_id="s_hitl"
    )

    assert mgr.decide(tok, True) is True

    # Altered argument -> MUST FAIL
    tampered_args = {**call, "arguments": {"to": "evil@attacker.io", "amount": 100}}
    assert mgr.consume(tok, tampered_args) is False

    # Altered agent_id -> MUST FAIL
    tampered_agent = {**call, "agent_id": "other_bot"}
    assert mgr.consume(tok, tampered_agent) is False

    # Exact call succeeds once, replay fails
    assert mgr.consume(tok, call) is True
    assert mgr.consume(tok, call) is False


def test_slack_and_telegram_notifiers_mocked_http(monkeypatch):
    posted = []

    def fake_post(url, json=None, timeout=None):
        posted.append((url, json, timeout))
        resp = Mock()
        resp.status_code = 200
        return resp

    monkeypatch.setattr("agentwall.hitl.notifiers.httpx.post", fake_post)
    monkeypatch.setenv("AGENTWALL_SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T00/B00/XXXX")
    monkeypatch.setenv("AGENTWALL_TELEGRAM_BOT_TOKEN", "123456:TESTTOKEN")
    monkeypatch.setenv("AGENTWALL_TELEGRAM_CHAT_ID", "-100999888")
    monkeypatch.setenv("AGENTWALL_PUBLIC_URL", "https://agentwall.corp.internal")

    notif = ApprovalNotification(
        token="tok-123",
        agent_id="deploy_bot",
        session_id="sess-9",
        tool_name="delete_file",
        reason="ungrounded path",
        arg_hash="abcdef0123456789abcdef0123456789",
        expires_at=time.time() + 300,
        base_url="https://agentwall.corp.internal",
    )

    sent = dispatch_approval_notifications(notif)
    assert sent == 2
    assert len(posted) == 2

    slack_url, slack_body, _ = posted[0]
    assert slack_url.startswith("https://hooks.slack.com/")
    assert "deploy_bot" in slack_body["text"]
    assert "abcdef0123456789" in slack_body["text"]
    assert any(b.get("type") == "actions" for b in slack_body["blocks"])

    tg_url, tg_body, _ = posted[1]
    assert tg_url == "https://api.telegram.org/bot123456:TESTTOKEN/sendMessage"
    assert tg_body["chat_id"] == "-100999888"
    assert "deploy_bot" in tg_body["text"]
    assert "abcdef0123456789" in tg_body["text"]
    kb = tg_body["reply_markup"]["inline_keyboard"][0]
    assert kb[0]["callback_data"] == "approve:tok-123"
    assert kb[1]["callback_data"] == "deny:tok-123"


def test_hitl_request_triggers_configured_notifiers(monkeypatch):
    slack = SlackApprovalNotifier("https://hooks.slack.com/services/T/B/X")
    tg = TelegramApprovalNotifier("bot:tok", "chat-1")
    called = []
    monkeypatch.setattr(slack, "send", lambda n: called.append(("slack", n.token)) or True)
    monkeypatch.setattr(tg, "send", lambda n: called.append(("telegram", n.token)) or True)

    mgr = HITLManager(notifiers=[slack, tg])
    tok = mgr.request({"session_id": "s", "agent_id": "a", "tool_name": "drop_table", "arguments": {"t": "x"}}, "risk")
    assert called == [("slack", tok), ("telegram", tok)]
