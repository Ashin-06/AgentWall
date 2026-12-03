"""Agent identity comes from the credential, not from a header the caller writes."""
import pytest
from fastapi import HTTPException

from agentwall import auth


def test_parse_keys_binds_agent_ids_and_keeps_padded_keys():
    keys = auth.parse_keys("copilot=k1-abcdef, plainkey ,ci:bot=k2==, bad id=k3")
    assert keys == {"k1-abcdef": "copilot", "plainkey": None, "k2==": "ci:bot", "bad id=k3": None}


def test_bound_key_cannot_act_as_another_agent(monkeypatch):
    monkeypatch.setattr(auth, "BOUND_AGENTS", {"copilot", "admin_bot"})
    principal = {"sub": "api_key", "agent": "copilot"}
    assert auth.resolve_agent(principal, None) == "copilot"
    assert auth.resolve_agent(principal, "copilot") == "copilot"
    with pytest.raises(HTTPException) as e:
        auth.resolve_agent(principal, "admin_bot")
    assert e.value.status_code == 403


def test_bound_identity_cannot_be_claimed_by_other_credentials(monkeypatch):
    monkeypatch.setattr(auth, "BOUND_AGENTS", {"admin_bot"})
    with pytest.raises(HTTPException):
        auth.resolve_agent({"sub": "api_key", "agent": None}, "admin_bot")
    assert auth.resolve_agent({"sub": "api_key", "agent": None}, "scratch_agent") == "scratch_agent"


def test_production_refuses_unbound_keys(monkeypatch):
    monkeypatch.setenv("AGENTWALL_ENV", "production")
    for name, value in (("AGENTWALL_JWT_SECRET", "j" * 40), ("AGENTWALL_HMAC_KEY", "h" * 40),
                        ("AGENTWALL_ADMIN_PASSWORD", "p" * 20)):
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(auth, "AUTH_ENABLED", True)
    monkeypatch.setenv("AGENTWALL_API_KEYS", "k" * 40)
    with pytest.raises(RuntimeError, match="Bind every"):
        auth.validate_production_config()
    monkeypatch.setenv("AGENTWALL_API_KEYS", "copilot=" + "k" * 40)
    auth.validate_production_config()


def test_gateway_default_session_id_is_not_guessable(client, monkeypatch):
    from unittest.mock import AsyncMock
    monkeypatch.setenv("AGENTWALL_UPSTREAM_KEY", "k")
    fwd = AsyncMock(return_value=(200, {"choices": [{"message": {"content": "hi"}}]}))
    monkeypatch.setattr("agentwall.main._forward", fwd)
    client.app.state.proxy.proxy.injection.analyse = AsyncMock(return_value={"score": 0.0, "source": "test"})
    seen = []
    orig = client.app.state.proxy.observe

    async def spy(payload):
        seen.append(payload["session_id"])
        return await orig(payload)
    monkeypatch.setattr(client.app.state.proxy, "observe", spy)
    client.post("/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "hello"}]})
    assert seen and all(s.startswith("SESS_") and len(s) > 30 for s in seen)
