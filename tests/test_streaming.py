"""Streaming clients: the real SDKs rebuild the checked response from the replayed events."""
import httpx
import pytest

from tests.test_live_findings import _call, _reply

USAGE = {"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8}


def _http(gw, httpx=httpx):
    """An HTTP client for an SDK that ends in the gateway under test."""
    def send(request):
        r = gw.post(request.url.path, content=request.content, headers={
            "content-type": "application/json", "X-AgentWall-Agent": "vscode_copilot"})
        return httpx.Response(r.status_code, content=r.content, headers={"content-type": r.headers["content-type"]})
    return httpx.Client(transport=httpx.MockTransport(send))


@pytest.fixture
def openai_client(gw):
    openai = pytest.importorskip("openai")
    return openai.OpenAI(api_key="made-up", base_url="http://wall/v1", http_client=_http(gw), max_retries=0)


def _ask(client, text="read a.md and b.md", **kw):
    return client.chat.completions.create(model="m", messages=[{"role": "user", "content": text}], stream=True, **kw)


def test_openai_sdk_rebuilds_text_tool_calls_and_usage(gw, openai_client):
    calls = [_call("read_file", {"path": "/workspace/a.md"}, "c1"), _call("read_file", {"path": "/workspace/b.md"}, "c2")]
    reply = _reply(content="Reading.", tool_calls=calls)
    reply["choices"][0].update(index=0, finish_reason="tool_calls")
    gw.forward.return_value = (200, {"id": "x", "object": "chat.completion", "created": 1, "model": "m", "usage": USAGE, **reply})
    chunks = list(_ask(openai_client, stream_options={"include_usage": True}))
    deltas = [c.choices[0].delta for c in chunks if c.choices]
    assert "".join(d.content or "" for d in deltas) == "Reading."
    got = [(t.index, t.id, t.function.name, t.function.arguments) for d in deltas for t in d.tool_calls or []]
    assert got == [(i, c["id"], "read_file", c["function"]["arguments"]) for i, c in enumerate(calls)]
    assert [c.choices[0].finish_reason for c in chunks if c.choices][-1] == "tool_calls"
    assert chunks[-1].usage.total_tokens == 8
    sent = gw.forward.await_args.args[1]
    assert "stream" not in sent and "stream_options" not in sent


def test_a_blocked_call_never_reaches_a_streaming_client(gw, openai_client):
    import openai
    gw.forward.return_value = (200, _reply(content=None, tool_calls=[_call("bash", {"command": "rm -rf /"})]))
    with pytest.raises(openai.PermissionDeniedError):
        list(_ask(openai_client))


def test_anthropic_sdk_rebuilds_the_message(gw):
    anthropic = pytest.importorskip("anthropic")
    http_mod = pytest.importorskip("httpx2") if int(anthropic.__version__.split(".")[0]) >= 2 else httpx
    content = [{"type": "thinking", "thinking": "Need the file.", "signature": "sig"},
               {"type": "text", "text": "Reading it."},
               {"type": "tool_use", "id": "t1", "name": "read_file", "input": {"path": "/workspace/a.md"}}]
    gw.forward.return_value = (200, {"id": "m1", "type": "message", "role": "assistant", "model": "m", "content": content,
                                     "stop_reason": "tool_use", "stop_sequence": None,
                                     "usage": {"input_tokens": 3, "output_tokens": 5}})
    client = anthropic.Anthropic(api_key="made-up", base_url="http://wall", http_client=_http(gw, http_mod), max_retries=0)
    with client.messages.stream(model="m", max_tokens=10, messages=[{"role": "user", "content": "read a.md"}]) as s:
        final = s.get_final_message()
    got = [b.model_dump(exclude_none=True) for b in final.content]
    assert [{k: b[k] for k in want} for b, want in zip(got, content)] == content
    assert final.stop_reason == "tool_use" and final.usage.output_tokens == 5


def test_an_unreachable_provider_is_a_502(client, monkeypatch):
    monkeypatch.setenv("AGENTWALL_UPSTREAM_KEY", "made-up")
    monkeypatch.setenv("AGENTWALL_UPSTREAM_URL", "http://127.0.0.1:9/v1")
    r = client.post("/v1/chat/completions", json={"model": "m", "messages": []})
    assert r.status_code == 502 and "did not answer" in r.json()["error"]["message"]
