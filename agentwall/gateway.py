"""
Policy enforcement for the LLM gateway (/v1/chat/completions, /v1/messages, /v1/proxy/{host}).

Request: every tool call already in the conversation, and the message text (user, system and
tool-result content) as one synthetic `llm_request` call, go through the full proxy pipeline
(normalisation, Layer 1 policy and RBAC, PII masking in the audit log, Layers 2-3). Any BLOCK stops
the request before it reaches the provider.

Response (non-streaming and SSE streaming): every tool call the model returns goes through the
intent guard (grant, provenance, content, secret-flow taint, path scopes, shell risk classes) and
the full proxy pipeline. In SSE streaming mode (`stream: true` / `:streamGenerateContent`),
tool-call delta chunks are buffered until complete so blocked or approval-required tool calls NEVER
leak to the client; safe text deltas are sanitised in-flight and permitted chunks are replayed as
valid SSE.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

# -- extraction ---------------------------------------------------------------


def _args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return {"raw": raw}
    return raw if isinstance(raw, dict) else {"value": raw}


def _text_parts(content: Any) -> list[str]:
    """Strings inside an OpenAI/Anthropic message content (str or list of blocks)."""
    if isinstance(content, str):
        return [content]
    out: list[str] = []
    for block in content if isinstance(content, list) else []:
        if not isinstance(block, dict):
            continue
        if isinstance(block.get("text"), str):
            out.append(block["text"])
        if block.get("type") == "tool_result":
            out += _text_parts(block.get("content"))
    return out


def request_tool_calls(protocol: str, body: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    calls: list[tuple[str, dict[str, Any]]] = []
    if protocol == "google":
        for c in body.get("contents") or []:
            for p in c.get("parts") or []:
                if isinstance(p.get("functionCall"), dict):
                    calls.append((p["functionCall"].get("name", "unknown"), _args(p["functionCall"].get("args"))))
        return calls
    for m in body.get("messages") or []:
        for tc in m.get("tool_calls") or []:  # OpenAI
            fn = tc.get("function") or {}
            calls.append((fn.get("name", "unknown"), _args(fn.get("arguments"))))
        for block in m.get("content") if isinstance(m.get("content"), list) else []:  # Anthropic
            if isinstance(block, dict) and block.get("type") == "tool_use":
                calls.append((block.get("name", "unknown"), _args(block.get("input"))))
    return calls


def request_text(protocol: str, body: dict[str, Any]) -> list[str]:
    if protocol == "google":
        parts = [p.get("text") for c in body.get("contents") or [] for p in c.get("parts") or []]
        sys_inst = body.get("systemInstruction") or {}
        parts += [p.get("text") for p in sys_inst.get("parts") or []]
        return [t for t in parts if isinstance(t, str)]
    texts = _text_parts(body.get("system"))  # Anthropic top-level system
    for m in body.get("messages") or []:
        texts += _text_parts(m.get("content"))
    return texts


def response_tool_calls(protocol: str, data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    calls: list[tuple[str, dict[str, Any]]] = []
    if protocol == "openai":
        for ch in data.get("choices") or []:
            for tc in (ch.get("message") or {}).get("tool_calls") or []:
                fn = tc.get("function") or {}
                calls.append((fn.get("name", "unknown"), _args(fn.get("arguments"))))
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


def tool_def_sha256_for_call(protocol: str, body: dict[str, Any], tool_name: str) -> str:
    """Compute canonical SHA-256 of the tool definition declared for `tool_name` in the LLM request body.

    Returns empty string if the request body does not declare a matching tool definition.
    """
    if not isinstance(body, dict) or not tool_name:
        return ""
    target = tool_name.strip().lower()
    raw_tools = body.get("tools") or []
    if not isinstance(raw_tools, list):
        return ""

    if protocol == "google":
        for entry in raw_tools:
            if not isinstance(entry, dict):
                continue
            for decl in entry.get("functionDeclarations") or []:
                if isinstance(decl, dict) and str(decl.get("name", "")).strip().lower() == target:
                    canonical = json.dumps(decl, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    return hashlib.sha256(canonical).hexdigest()
        return ""

    for entry in raw_tools:
        if not isinstance(entry, dict):
            continue
        if protocol == "openai":
            fn = entry.get("function") if isinstance(entry.get("function"), dict) else entry
            if isinstance(fn, dict) and str(fn.get("name", "")).strip().lower() == target:
                canonical = json.dumps(fn, sort_keys=True, separators=(",", ":")).encode("utf-8")
                return hashlib.sha256(canonical).hexdigest()
        else:
            if str(entry.get("name", "")).strip().lower() == target:
                canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
                return hashlib.sha256(canonical).hexdigest()
    return ""


def sanitise_response(
    protocol: str,
    data: dict[str, Any],
    clean: Callable[[str], tuple[str, list[Any]]],
) -> int:
    """Run `clean(text) -> (text, removals)` over response text in place; returns removal count."""
    removed = 0

    def fix(holder: dict[str, Any], key: str) -> None:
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


# -- enforcement --------------------------------------------------------------


async def check_calls(
    observe: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    session_id: str,
    agent_id: str,
    calls: list[tuple[str, dict[str, Any]]],
    call_prefix: str,
) -> dict[str, Any] | None:
    """Evaluate calls through the proxy; return the first BLOCK event, else None."""
    for i, (name, args) in enumerate(calls):
        event = await observe(
            {
                "session_id": session_id,
                "agent_id": agent_id,
                "call_id": f"{call_prefix}{i}",
                "tool_name": name,
                "arguments": args,
                "source_fmt": "gateway",
            }
        )
        if event["verdict"] == "BLOCK":
            return event
    return None


# -- SSE streaming enforcement ------------------------------------------------


def format_sse_event(data: Any, event: str | None = None) -> str:
    """Serialize a payload (dict or string) as a standard SSE frame."""
    payload = data if isinstance(data, str) else json.dumps(data, separators=(",", ":"))
    prefix = f"event: {event}\n" if event else ""
    return f"{prefix}data: {payload}\n\n"


async def iter_sse_events(raw_lines: AsyncIterator[str]) -> AsyncIterator[tuple[str | None, str]]:
    """Parse an async stream of SSE text lines into `(event_name, data_str)` tuples."""
    event_name: str | None = None
    data_lines: list[str] = []

    async for raw in raw_lines:
        line = raw.rstrip("\r\n")
        if line == "":
            if data_lines:
                yield event_name, "\n".join(data_lines)
                event_name = None
                data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event_name = line[6:].strip() or None
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))

    if data_lines:
        yield event_name, "\n".join(data_lines)


def _policy_sse_frame(err: dict[str, Any]) -> str:
    event_type = str(err.get("type") or "agentwall_blocked")
    return format_sse_event({"error": err}, event=event_type)


async def stream_enforced_sse(
    protocol: str,
    raw_lines: AsyncIterator[str],
    evaluate_tool_call: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any] | None]],
    clean_text: Callable[[str], tuple[str, list[Any]]],
) -> AsyncIterator[str]:
    """Stream SSE chunks with buffered tool-call verification and in-flight text sanitisation.

    `evaluate_tool_call(tool_name, args)` returns `None` when permitted, or an error dict
    (`{"type": "agentwall_blocked"|"agentwall_needs_approval", ...}`) when blocked/held.
    Blocked/held tool calls are NEVER emitted to the client.
    """
    if protocol == "openai":
        async for chunk in _stream_openai(raw_lines, evaluate_tool_call, clean_text):
            yield chunk
    elif protocol == "anthropic":
        async for chunk in _stream_anthropic(raw_lines, evaluate_tool_call, clean_text):
            yield chunk
    else:
        async for chunk in _stream_google(raw_lines, evaluate_tool_call, clean_text):
            yield chunk


async def _stream_openai(
    raw_lines: AsyncIterator[str],
    evaluate_tool_call: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any] | None]],
    clean_text: Callable[[str], tuple[str, list[Any]]],
) -> AsyncIterator[str]:
    # Buffer tool-call deltas keyed by tool-call index so partial/malicious tool calls never leak.
    tool_accum: dict[int, dict[str, str]] = {}
    tool_buffered_frames: list[str] = []
    done_seen = False

    async def flush_tool_calls() -> tuple[list[str], dict[str, Any] | None]:
        nonlocal tool_accum, tool_buffered_frames
        if not tool_accum:
            return [], None
        for idx in sorted(tool_accum):
            entry = tool_accum[idx]
            name = entry.get("name") or "unknown"
            args = _args(entry.get("arguments", ""))
            err = await evaluate_tool_call(name, args)
            if err is not None:
                tool_accum = {}
                tool_buffered_frames = []
                return [], err
        frames = list(tool_buffered_frames)
        tool_accum = {}
        tool_buffered_frames = []
        return frames, None

    async for event_name, data_str in iter_sse_events(raw_lines):
        if data_str.strip() == "[DONE]":
            done_seen = True
            frames, err = await flush_tool_calls()
            if err is not None:
                yield _policy_sse_frame(err)
                yield format_sse_event("[DONE]")
                return
            for frame in frames:
                yield frame
            yield format_sse_event("[DONE]")
            return

        try:
            chunk = json.loads(data_str)
        except ValueError:
            yield format_sse_event(data_str, event=event_name)
            continue

        choices = chunk.get("choices") or []
        has_tool_delta = False
        finish_tool_calls = False

        for ch in choices:
            delta = ch.get("delta") or {}
            # Sanitise text content deltas in-flight.
            if isinstance(delta.get("content"), str) and delta["content"]:
                cleaned, _ = clean_text(delta["content"])
                delta["content"] = cleaned

            # Accumulate OpenAI `tool_calls` deltas.
            tcs = delta.get("tool_calls") or []
            if tcs:
                has_tool_delta = True
                for tc in tcs:
                    idx = int(tc.get("index", 0))
                    acc = tool_accum.setdefault(idx, {"name": "", "arguments": ""})
                    fn = tc.get("function") or {}
                    if fn.get("name"):
                        acc["name"] += str(fn["name"])
                    if fn.get("arguments") is not None:
                        acc["arguments"] += str(fn["arguments"])

            # Legacy `function_call` delta format.
            fc = delta.get("function_call")
            if isinstance(fc, dict):
                has_tool_delta = True
                acc = tool_accum.setdefault(0, {"name": "", "arguments": ""})
                if fc.get("name"):
                    acc["name"] += str(fc["name"])
                if fc.get("arguments") is not None:
                    acc["arguments"] += str(fc["arguments"])

            if ch.get("finish_reason") in ("tool_calls", "function_call") or (
                ch.get("finish_reason") and tool_accum
            ):
                finish_tool_calls = True

        frame = format_sse_event(chunk, event=event_name)
        if has_tool_delta:
            tool_buffered_frames.append(frame)
            if finish_tool_calls:
                frames, err = await flush_tool_calls()
                if err is not None:
                    yield _policy_sse_frame(err)
                    yield format_sse_event("[DONE]")
                    return
                for f in frames:
                    yield f
            continue

        if finish_tool_calls and tool_accum:
            tool_buffered_frames.append(frame)
            frames, err = await flush_tool_calls()
            if err is not None:
                yield _policy_sse_frame(err)
                yield format_sse_event("[DONE]")
                return
            for f in frames:
                yield f
            continue

        yield frame

    # Stream ended without explicit [DONE]; flush any remaining buffered tool calls.
    if tool_accum:
        frames, err = await flush_tool_calls()
        if err is not None:
            yield _policy_sse_frame(err)
            yield format_sse_event("[DONE]")
            return
        for f in frames:
            yield f
    if not done_seen:
        yield format_sse_event("[DONE]")


async def _stream_anthropic(
    raw_lines: AsyncIterator[str],
    evaluate_tool_call: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any] | None]],
    clean_text: Callable[[str], tuple[str, list[Any]]],
) -> AsyncIterator[str]:
    # Track active tool_use content blocks by block index.
    active_tools: dict[int, dict[str, Any]] = {}

    async for event_name, data_str in iter_sse_events(raw_lines):
        try:
            payload = json.loads(data_str)
        except ValueError:
            yield format_sse_event(data_str, event=event_name)
            continue

        ev_type = event_name or payload.get("type")

        if ev_type == "content_block_start":
            idx = int(payload.get("index", 0))
            cb = payload.get("content_block") or {}
            if cb.get("type") == "tool_use":
                active_tools[idx] = {
                    "name": str(cb.get("name") or "unknown"),
                    "input_init": cb.get("input") if isinstance(cb.get("input"), dict) else {},
                    "partial_json": "",
                    "frames": [format_sse_event(payload, event=ev_type)],
                }
                continue
            if cb.get("type") == "text" and isinstance(cb.get("text"), str) and cb["text"]:
                cb["text"], _ = clean_text(cb["text"])
            yield format_sse_event(payload, event=ev_type)
            continue

        if ev_type == "content_block_delta":
            idx = int(payload.get("index", 0))
            delta = payload.get("delta") or {}
            if idx in active_tools:
                if delta.get("type") == "input_json_delta":
                    active_tools[idx]["partial_json"] += str(delta.get("partial_json", ""))
                active_tools[idx]["frames"].append(format_sse_event(payload, event=ev_type))
                continue
            if delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
                delta["text"], _ = clean_text(delta["text"])
            yield format_sse_event(payload, event=ev_type)
            continue

        if ev_type == "content_block_stop":
            idx = int(payload.get("index", 0))
            if idx in active_tools:
                tool_state = active_tools.pop(idx)
                tool_state["frames"].append(format_sse_event(payload, event=ev_type))
                raw_json = tool_state["partial_json"].strip()
                args = _args(raw_json) if raw_json else tool_state["input_init"]
                err = await evaluate_tool_call(tool_state["name"], args)
                if err is not None:
                    yield _policy_sse_frame(err)
                    yield format_sse_event({"type": "message_stop"}, event="message_stop")
                    return
                for frame in tool_state["frames"]:
                    yield frame
                continue
            yield format_sse_event(payload, event=ev_type)
            continue

        yield format_sse_event(payload, event=ev_type)

    # Flush any unclosed tool_use block safely (fail closed / evaluate before emitting).
    for idx in sorted(active_tools):
        tool_state = active_tools.pop(idx)
        raw_json = tool_state["partial_json"].strip()
        args = _args(raw_json) if raw_json else tool_state["input_init"]
        err = await evaluate_tool_call(tool_state["name"], args)
        if err is not None:
            yield _policy_sse_frame(err)
            yield format_sse_event({"type": "message_stop"}, event="message_stop")
            return
        for frame in tool_state["frames"]:
            yield frame


async def _stream_google(
    raw_lines: AsyncIterator[str],
    evaluate_tool_call: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any] | None]],
    clean_text: Callable[[str], tuple[str, list[Any]]],
) -> AsyncIterator[str]:
    async for event_name, data_str in iter_sse_events(raw_lines):
        if data_str.strip() == "[DONE]":
            yield format_sse_event("[DONE]")
            return
        try:
            payload = json.loads(data_str)
        except ValueError:
            yield format_sse_event(data_str, event=event_name)
            continue

        for cand in payload.get("candidates") or []:
            for part in (cand.get("content") or {}).get("parts") or []:
                if isinstance(part.get("text"), str) and part["text"]:
                    part["text"], _ = clean_text(part["text"])
                if isinstance(part.get("functionCall"), dict):
                    fc = part["functionCall"]
                    name = str(fc.get("name") or "unknown")
                    args = _args(fc.get("args"))
                    err = await evaluate_tool_call(name, args)
                    if err is not None:
                        yield _policy_sse_frame(err)
                        yield format_sse_event("[DONE]")
                        return
        yield format_sse_event(payload, event=event_name)
