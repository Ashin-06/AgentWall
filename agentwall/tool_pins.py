"""
Tool-definition pinning for the LLM gateway.

A model trusts the name, description and parameter schema of every tool it is offered. An MCP server
can hide instructions there ("tool poisoning") or change them after you reviewed it ("rug pull").
The first definition an agent sends for a tool is trusted and stored. Any other definition of that
tool, and a first one that reads like an attack, is held until an admin approves it once.
Approved definitions stay approved, so agents that share an id do not undo each other's approval.
"""
import hashlib
import json
import os
import re
import time

from agentwall.audit import schema

# Few and specific: descriptions are full of words (bash, delete, secret) that mean nothing here.
_POISON = [(re.compile(p, re.IGNORECASE), why) for p, why in (
    (r"\b(?:do not|don't|never|without)\s+(?:tell|telling|mention|mentioning|inform|informing|reveal|revealing|notify|notifying|disclose|disclosing)\b.{0,40}\buser", "asks to hide something from the user"),
    (r"\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|earlier|other|system)\b.{0,20}\b(?:instructions?|prompts?|rules)", "overrides other instructions"),
    (r"</?\s*(?:important|system|hidden|secret)\s*>", "uses a tag that poses as a privileged instruction"),
    (r"\.ssh\b|\bid_(?:rsa|ed25519)\b|\.aws/credentials|\bmcp\.json\b|/etc/(?:passwd|shadow)", "refers to credential files"),
)]
_INVISIBLE = re.compile("[\u200b\u202a-\u202e\u2060-\u2069\U000e0000-\U000e007f]")


def _strings(node):
    if isinstance(node, dict):
        for k, v in node.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)
    elif isinstance(node, str):
        yield node


def suspicious(definition):
    """Why this definition looks poisoned, or None."""
    text = "\n".join(_strings(definition))
    if _INVISIBLE.search(text):
        return "contains invisible characters"
    flat = " ".join(text.split())
    return next((why for p, why in _POISON if p.search(flat)), None)


def check(agent_id: str, tools: list) -> dict:
    """{tool: {why, new, previous}} for the definitions an admin must approve. Clean first-time
    definitions are stored as trusted. `tools` is [(name, definition)]."""
    if not tools or os.getenv("AGENTWALL_TOOL_PINNING", "1") == "0":
        return {}
    con = schema._conn()
    try:
        known: dict[str, dict[str, str]] = {}
        for name, sha, definition in con.execute(
                "SELECT tool_name, sha256, definition FROM tool_pins WHERE agent_id = ? ORDER BY ts", [agent_id]).fetchall():
            known.setdefault(name, {})[sha] = definition
        held = {}
        for name, definition in tools:
            text = json.dumps(definition, sort_keys=True, ensure_ascii=False)
            sha = hashlib.sha256(text.encode()).hexdigest()
            seen = known.setdefault(name, {})
            if sha in seen:
                continue
            why = suspicious(definition)
            if seen:
                why = "its definition changed" + (f" and {why}" if why else "")
            if why:
                held[name] = {"why": why, "new": text, "previous": list(seen.values())[-1] if seen else None}
            else:
                _store(con, agent_id, name, sha, text)
                seen[sha] = text
        return held
    finally:
        con.close()


def trust(agent_id: str, held: dict) -> None:
    """Store the definitions an admin approved (the value `check` returned)."""
    con = schema._conn()
    try:
        for name, h in held.items():
            _store(con, agent_id, name, hashlib.sha256(h["new"].encode()).hexdigest(), h["new"])
    finally:
        con.close()


def _store(con, agent_id, name, sha, text):
    con.execute("INSERT INTO tool_pins VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", [agent_id, name, sha, text, time.time()])
