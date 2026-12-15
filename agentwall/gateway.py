"""
Policy enforcement for the LLM gateway (/v1/chat/completions, /v1/messages, /v1/proxy/{host}).

Request: the message text (user, system and tool-result content) goes through the full proxy
pipeline as one synthetic `llm_request` call. Tool calls already in the conversation were decided
when the model made them; they are re-checked against policy, RBAC and honeytokens only. Any BLOCK
stops the request before it reaches the provider.

Response: every tool call the model returns goes through the same pipeline; any BLOCK replaces the
response with an error so the agent never executes it. Text content in the response passes through
the output sanitiser.

Streaming clients are served too: the provider is asked for the whole response, and only after the
checks is it replayed as events (`stream_events`). The text therefore arrives at once, not word by word.

Not covered: images and other non-text parts, tools the provider runs itself
(hosted web search or code execution; remote MCP servers are rejected), and provider fields other
than those parsed below.
"""
import json
import re

# The only Gemini method whose request and response are understood here.
GOOGLE_PATH = re.compile(r"[a-z0-9.]+/v1(?:alpha|beta)?/(?:models|tunedModels)/[\w.-]+:generateContent")


class MalformedBody(ValueError):
    """The body does not have the provider's shape, so it cannot be checked."""


def inspection_view(protocol, body) -> dict:
    """`body` as the checks read it. Gemini accepts snake_case spellings of its fields; they are
    renamed here so `function_call` is inspected like `functionCall`. The original is forwarded."""
    if not isinstance(body, dict):
        raise MalformedBody("the request body must be a JSON object")
    if protocol == "anthropic" and body.get("mcp_servers"):
        raise MalformedBody("mcp_servers runs tools at the provider, where AgentWall cannot check them; "
                            "connect the MCP server to the agent instead")
    if protocol != "google":
        return body

    def camel(d):
        if not isinstance(d, dict):
            raise MalformedBody("contents and parts must be JSON objects")
        d = dict(d)
        for snake, name in (("function_call", "functionCall"), ("function_response", "functionResponse"),
                            ("system_instruction", "systemInstruction")):
            if snake in d:
                if name in d:
                    raise MalformedBody(f"both {snake} and {name} are set")
                d[name] = d.pop(snake)
        return d

    def turn(c):
        c = camel(c)
        return {**c, "parts": [camel(p) for p in c.get("parts") or []]}

    out = camel(body)
    out["contents"] = [turn(c) for c in out.get("contents") or []]
    if out.get("systemInstruction"):
        out["systemInstruction"] = turn(out["systemInstruction"])
    return out

# -- extraction ---------------------------------------------------------------

def _args(raw):
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return {"raw": raw}
    return raw if isinstance(raw, dict) else {"value": raw}


def _text_parts(content):
    """Strings inside an OpenAI/Anthropic message content (str or list of blocks)."""
    if isinstance(content, str):
        return [content]
    out = []
    for block in content if isinstance(content, list) else []:
        if not isinstance(block, dict):
            continue
        if isinstance(block.get("text"), str):
            out.append(block["text"])
        if block.get("type") == "tool_result":
            out += _text_parts(block.get("content"))
    return out


def _openai_calls(msg):
    """Every form of tool call in an OpenAI message: function, custom (free-text input) and the
    legacy `function_call`. An unknown form is returned too, so it is never silently let through."""
    calls = [(tc, tc.get("function") or tc.get("custom") or {}) for tc in msg.get("tool_calls") or []]
    if msg.get("function_call"):
        calls.append(({}, msg["function_call"]))
    return [(fn.get("name") or tc.get("type") or "unknown", _args(fn.get("arguments", fn.get("input", tc)))) for tc, fn in calls]


def tool_definitions(protocol, body):
    """[(name, definition)] for every tool the request offers the model."""
    tools = list(body.get("tools") or [])
    if protocol == "google":
        out = []
        for t in tools:
            t = dict(t)
            declared = [d for k in ("functionDeclarations", "function_declarations") for d in t.pop(k, None) or []]
            out += [(d.get("name", "unknown"), d) for d in declared] + list(t.items())
        return out
    out = []
    for t in tools + list(body.get("functions") or []):  # `functions` is OpenAI's legacy field
        inner = t.get("function") or t.get("custom") or t
        # cache_control is a caching hint that clients move between tools: not part of the definition.
        out.append((str(inner.get("name") or t.get("type") or "unknown"), {k: v for k, v in t.items() if k != "cache_control"}))
    return out


def request_tool_calls(protocol, body):
    calls = []
    if protocol == "google":
        for c in body.get("contents") or []:
            for p in c.get("parts") or []:
                if isinstance(p.get("functionCall"), dict):
                    calls.append((p["functionCall"].get("name", "unknown"), _args(p["functionCall"].get("args"))))
        return calls
    for m in body.get("messages") or []:
        calls += _openai_calls(m)
        for block in m.get("content") if isinstance(m.get("content"), list) else []:  # Anthropic
            if isinstance(block, dict) and block.get("type") == "tool_use":
                calls.append((block.get("name", "unknown"), _args(block.get("input"))))
    return calls


def request_text(protocol, body):
    if protocol == "google":
        parts = [p.get("text") for c in body.get("contents") or [] for p in c.get("parts") or []]
        sys = body.get("systemInstruction") or {}
        parts += [p.get("text") for p in sys.get("parts") or []]
        parts += [str(p["functionResponse"].get("response")) for c in body.get("contents") or []
                  for p in c.get("parts") or [] if isinstance(p.get("functionResponse"), dict)]
        return [t for t in parts if isinstance(t, str)]
    texts = _text_parts(body.get("system"))  # Anthropic top-level system
    for m in body.get("messages") or []:
        texts += _text_parts(m.get("content"))
    return texts


def response_tool_calls(protocol, data):
    calls = []
    if protocol == "openai":
        for ch in data.get("choices") or []:
            calls += _openai_calls(ch.get("message") or {})
    elif protocol == "anthropic":
        for block in data.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                calls.append((block.get("name", "unknown"), _args(block.get("input"))))
    else:
        for cand in data.get("candidates") or []:
            for p in (cand.get("content") or {}).get("parts") or []:
                if isinstance(p.get("functionCall"), dict):
                    calls.append((p["functionCall"].get("name", "unknown"), _args(p["functionCall"].get("args"))))
    return calls


def sanitise_response(protocol, data, clean):
    """Run `clean(text) -> (text, removals)` over response text in place; returns removal count."""
    removed = 0

    def fix(holder, key):
        nonlocal removed
        if isinstance(holder.get(key), str):
            holder[key], r = clean(holder[key])
            removed += len(r)

    if protocol == "openai":
        for ch in data.get("choices") or []:
            fix(ch.get("message") or {}, "content")
    elif protocol == "anthropic":
        for block in data.get("content") or []:
            if isinstance(block, dict):
                fix(block, "text")
    else:
        for cand in data.get("candidates") or []:
            for p in (cand.get("content") or {}).get("parts") or []:
                fix(p, "text")
    return removed


# -- streaming ----------------------------------------------------------------

def stream_events(protocol, data, include_usage=False):
    """A complete, checked response as the server-sent events a streaming client expects."""
    def sse(payload, event=None):
        return (f"event: {event}\n" if event else "") + f"data: {json.dumps(payload)}\n\n"

    if protocol == "openai":
        base = {**{k: v for k, v in data.items() if k not in ("choices", "usage")}, "object": "chat.completion.chunk"}
        choices = data.get("choices") or []
        for ch in choices:
            delta = dict(ch.get("message") or {})
            if delta.get("tool_calls"):
                delta["tool_calls"] = [{"index": i, **tc} for i, tc in enumerate(delta["tool_calls"])]
            yield sse({**base, "choices": [{**{k: v for k, v in ch.items() if k != "message"}, "delta": delta, "finish_reason": None}]})
        for ch in choices:
            yield sse({**base, "choices": [{"index": ch.get("index", 0), "delta": {}, "finish_reason": ch.get("finish_reason")}]})
        if include_usage:
            yield sse({**base, "choices": [], "usage": data.get("usage")})
        yield "data: [DONE]\n\n"
        return

    def event(kind, **fields):
        return sse({"type": kind, **fields}, kind)

    yield event("message_start", message={**data, "content": [], "stop_reason": None, "stop_sequence": None})
    for i, block in enumerate(data.get("content") or []):
        kind, start, deltas = block.get("type"), dict(block), []
        if kind == "text":
            start["text"] = ""
            deltas = [{"type": "text_delta", "text": block.get("text") or ""}]
            deltas += [{"type": "citations_delta", "citation": c} for c in start.pop("citations", None) or []]
        elif kind == "thinking":
            start.update(thinking="", signature="")
            deltas = [{"type": "thinking_delta", "thinking": block.get("thinking") or ""},
                      {"type": "signature_delta", "signature": block.get("signature") or ""}]
        elif kind in ("tool_use", "server_tool_use"):
            start["input"] = {}
            deltas = [{"type": "input_json_delta", "partial_json": json.dumps(block.get("input") or {})}]
        yield event("content_block_start", index=i, content_block=start)
        for d in deltas:
            yield event("content_block_delta", index=i, delta=d)
        yield event("content_block_stop", index=i)
    yield event("message_delta", delta={"stop_reason": data.get("stop_reason"), "stop_sequence": data.get("stop_sequence")},
                usage=data.get("usage") or {"output_tokens": 0})
    yield event("message_stop")


# -- enforcement --------------------------------------------------------------

async def check_calls(observe, session_id, agent_id, calls, call_prefix, history=False, approval=None, approved=None):
    """Evaluate calls through the proxy; return the first BLOCK event, else None. `approved` holds the
    indexes of calls a human already approved, and gains the one `approval` unlocks."""
    approved = set() if approved is None else approved
    for i, (name, args) in enumerate(calls):
        event = await observe({"session_id": session_id, "agent_id": agent_id,
                               "call_id": f"{call_prefix}{i}", "tool_name": name,
                               "arguments": args, "source_fmt": "gateway", "from_history": history,
                               "approval_token": approval, "human_approved": i in approved})
        if event["verdict"] == "BLOCK":
            return event
        if ((event.get("details") or {}).get("hitl") or {}).get("approved"):
            approved.add(i)
    return None
