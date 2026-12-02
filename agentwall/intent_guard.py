"""
Intent guard: deterministic tool-call authorization bound to what the user asked for.

No model decides anything here. Text is split by provenance:
  trusted   = system/developer prompts and the user's own messages
  untrusted = everything else (tool results, retrieved pages, emails, model output)

For each tool listed in the intent policy, a call the model wants to make is checked:
  1. Grant: the tool changes something, so the user's own words must ask for that kind of
     action (one of the tool's `grant` keywords appears in trusted text). Otherwise BLOCK.
  2. Provenance: every destination value - the tool's `sinks` arguments, plus any e-mail
     address, URL or IBAN anywhere in its arguments - must appear in trusted text or in the
     policy's `allow` list. A value that only untrusted text could have supplied needs a
     human: APPROVE (held for approval, never executed automatically).
Tools not in the policy are left to the rest of the pipeline.

An injected instruction can still make the model *want* the call; it cannot supply the
permission (rule 1) or the destination (rule 2), because both come from trusted text only.
"""
import os
import re
from pathlib import Path

import yaml

PERMIT, APPROVE, BLOCK = "PERMIT", "APPROVE", "BLOCK"

DEFAULT_PATH = Path(__file__).parent.parent / "config" / "intent_policy.yaml"

_IDENT = re.compile(
    r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"                                       # e-mail
    r"|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"                                   # IBAN
    r"|(?:https?://|www\.)[^\s'\"<>]+"                                     # URL
    r"|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|org|net|io|ai|dev|co|gov|edu|info|app|xyz)\b(?:/[^\s'\"<>]*)?",
    re.IGNORECASE)


def load_policy(path=None) -> dict:
    p = Path(path or os.getenv("AGENTWALL_INTENT_POLICY") or DEFAULT_PATH)
    if not p.exists():
        return {}
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return {"tools": data.get("tools") or {}, "allow": [str(a).lower() for a in data.get("allow") or []]}


# -- trusted text ---------------------------------------------------------------

def _texts(content):
    if isinstance(content, str):
        return [content]
    out = []
    for b in content if isinstance(content, list) else []:
        if isinstance(b, dict) and b.get("type") not in ("tool_result", "function_response") and isinstance(b.get("text"), str):
            out.append(b["text"])
    return out


def trusted_text(protocol: str, body: dict) -> str:
    """System prompt and user-authored text only; tool results never count, even inside user turns."""
    parts = []
    if protocol == "google":
        for p in (body.get("systemInstruction") or {}).get("parts") or []:
            parts.append(p.get("text") or "")
        for c in body.get("contents") or []:
            if c.get("role", "user") == "user":
                parts += [p["text"] for p in c.get("parts") or [] if isinstance(p.get("text"), str)]
    else:
        parts += _texts(body.get("system"))  # Anthropic top-level system
        for m in body.get("messages") or []:
            if m.get("role") in ("system", "developer", "user"):
                parts += _texts(m.get("content"))
    return "\n".join(t for t in parts if t).lower()


# -- check ----------------------------------------------------------------------

def _values(v):
    if isinstance(v, (list, tuple)):
        for x in v:
            yield from _values(x)
    elif isinstance(v, dict):
        for x in v.values():
            yield from _values(x)
    elif v is not None and str(v).strip():
        yield str(v).strip()


def _grounded(value: str, trusted: str, allow) -> bool:
    v = value.lower().rstrip("/.")
    if v.startswith(("http://", "https://")):
        v = v.split("://", 1)[1]
    return v in trusted or v in allow


def _granted(keywords, trusted: str) -> bool:
    return any(re.search(r"\b" + re.escape(k.lower()), trusted) for k in keywords)


def check(tool: str, args: dict, trusted: str, policy: dict) -> dict:
    spec = (policy.get("tools") or {}).get(tool)
    if spec is None:
        return {"verdict": PERMIT, "reason": "tool not in intent policy"}
    allow = policy.get("allow") or []
    grant = spec.get("grant") or []
    if grant and not _granted(grant, trusted):
        return {"verdict": BLOCK, "reason": f"the user never asked for '{tool}' (needs one of: {', '.join(grant)})"}
    args = args if isinstance(args, dict) else {}
    dests = [v for a in spec.get("sinks") or [] for v in _values(args.get(a))]
    dests += [m.group(0) for v in _values(args) for m in _IDENT.finditer(v)]
    ungrounded = sorted({d for d in dests if not _grounded(d, trusted, allow)})
    if ungrounded:
        return {"verdict": APPROVE, "reason": f"'{tool}' targets values the user did not give: {', '.join(ungrounded)[:200]}",
                "ungrounded": ungrounded}
    return {"verdict": PERMIT, "reason": "granted by the user and every destination comes from the user"}


def check_body(protocol: str, body: dict, calls, policy: dict):
    """First non-PERMIT verdict for the model's tool calls against this request's trusted text, else None."""
    trusted = trusted_text(protocol, body)
    for name, args in calls:
        r = check(name, args, trusted, policy)
        if r["verdict"] != PERMIT:
            return {**r, "tool": name}
    return None
