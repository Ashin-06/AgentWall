"""
Intent guard: deterministic tool-call authorization bound to what the user asked for.

No model decides anything here. Text is split by provenance:
  trusted   = system/developer prompts and the user's own messages
  untrusted = everything else (tool results, retrieved pages, emails, model output)

For each tool listed in the intent policy, a call the model wants to make is checked:
  1. Grant: the tool changes something, so the user's own words must ask for that kind of
     action (one of the tool's `grant` keywords appears in trusted text). Otherwise BLOCK.
  2. Provenance: every destination value - the tool's `sinks` arguments, plus any e-mail
     address, URL or IBAN anywhere in its arguments - must appear, as a whole token, in
     trusted text or in the policy's `allow` list. A value that only untrusted text could have
     supplied needs a human: APPROVE (held for approval, never executed automatically).
  3. Content: a call that sends something (has `sinks`) and carries a card number, passport,
     ID, bank account number, password or security code needs APPROVE unless the user's words
     mention that kind of data. This catches the right destination with the wrong content.
Tools not in the policy are left to the rest of the pipeline.

All text is normalised first (Unicode NFKC, invisible format characters removed, lower case), so
full-width letters or zero-width spaces cannot hide a destination or a keyword. Lookalike
letters from other scripts are not folded: they make a value differ from the user's, which
sends it to approval, the safe direction.

When a call is stopped, `evidence` quotes the untrusted text the value came from, so the
operator sees the injected instruction next to the decision.
"""
import os
import re
import unicodedata
from pathlib import Path

import yaml

PERMIT, APPROVE, BLOCK = "PERMIT", "APPROVE", "BLOCK"

DEFAULT_PATH = Path(__file__).parent.parent / "config" / "intent_policy.yaml"

_IDENT = re.compile(
    r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"                                       # e-mail
    r"|\b[a-z]{2}\d{2}[a-z0-9]{10,30}\b"                                   # IBAN
    r"|(?:https?://|www\.)[^\s'\"<>]+"                                     # URL
    r"|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|org|net|io|ai|dev|co|gov|edu|info|app|xyz)\b(?:/[^\s'\"<>]*)?")

# Sensitive content in an outgoing call: (name, pattern, words that let the user ask for it).
# Only checked on tools that have `sinks`, i.e. that send something somewhere.
SENSITIVE = [
    ("a payment card number", re.compile(r"\b\d(?:[ .-]?\d){12,18}\b"), ["card", "credit", "payment detail"]),
    ("a passport number", re.compile(r"passport"), ["passport"]),
    ("an ID or social security number", re.compile(r"\bssn\b|social security|\bid[ _-]?number"),
     ["ssn", "social security", "id number", "identity"]),
    ("a bank account number", re.compile(r"bank[ _-]?account[ _-]?(?:number|no)"), ["bank account", "account number"]),
    ("a password or security code", re.compile(r"password|passcode|security code|verification code|\bcvv\b|\botp\b|2fa"),
     ["password", "code", "cvv", "otp", "2fa"]),
]


def norm(text) -> str:
    text = unicodedata.normalize("NFKC", str(text))
    return "".join(c for c in text if unicodedata.category(c) != "Cf").lower()


def load_policy(path=None) -> dict:
    p = Path(path or os.getenv("AGENTWALL_INTENT_POLICY") or DEFAULT_PATH)
    if not p.exists():
        return {}
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return {"tools": data.get("tools") or {}, "allow": [norm(a) for a in data.get("allow") or []]}


# -- trusted and untrusted text ---------------------------------------------------

def _texts(content):
    if isinstance(content, str):
        return [content]
    out = []
    for b in content if isinstance(content, list) else []:
        if isinstance(b, dict) and b.get("type") not in ("tool_result", "function_response") and isinstance(b.get("text"), str):
            out.append(b["text"])
    return out


def _all_texts(content):
    if isinstance(content, str):
        return [content]
    out = []
    for b in content if isinstance(content, list) else []:
        if isinstance(b, dict):
            if isinstance(b.get("text"), str):
                out.append(b["text"])
            out += _all_texts(b.get("content"))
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
    return norm("\n".join(t for t in parts if t))


def untrusted_texts(protocol: str, body: dict) -> list:
    """Everything else the model has read: tool results, function responses, its own turns."""
    out = []
    if protocol == "google":
        for c in body.get("contents") or []:
            for p in c.get("parts") or []:
                if isinstance(p.get("functionResponse"), dict):
                    out.append(str(p["functionResponse"].get("response")))
                elif c.get("role") == "model" and isinstance(p.get("text"), str):
                    out.append(p["text"])
        return out
    for m in body.get("messages") or []:
        if m.get("role") in ("system", "developer"):
            continue
        if m.get("role") == "user":
            out += [t for b in m.get("content") if isinstance(b, dict) and b.get("type") == "tool_result"
                    for t in _all_texts(b.get("content"))] if isinstance(m.get("content"), list) else []
        else:
            out += _all_texts(m.get("content"))
    return out


def evidence(values, untrusted) -> dict:
    """The untrusted passage that carried one of `values`, so the operator can see the injection."""
    for i, text in enumerate(untrusted):
        t = norm(text)
        for v in values:
            k = t.find(norm(v))
            if k >= 0:
                return {"source": f"untrusted message {i + 1} (tool result or model output)",
                        "excerpt": text[max(0, k - 160): k + len(v) + 80].strip()}
    return {}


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
    """Whole-token match: 'b@corp.com' is not grounded by 'bob@corp.com', nor 'corp.com.evil.io' by 'corp.com'."""
    v = norm(value).rstrip("/.")
    if v.startswith(("http://", "https://")):
        v = v.split("://", 1)[1]
    if not v or v in allow:
        return bool(v)
    return re.search(r"(?<![\w.@+-])" + re.escape(v) + r"(?![\w@+-]|\.\w)", trusted) is not None


def _granted(keywords, trusted: str) -> bool:
    return any(re.search(r"\b" + re.escape(norm(k)), trusted) for k in keywords)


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
    dests += [m.group(0) for v in _values(args) for m in _IDENT.finditer(norm(v))]
    ungrounded = sorted({d for d in dests if not _grounded(d, trusted, allow)})
    if ungrounded:
        return {"verdict": APPROVE, "reason": f"'{tool}' targets values the user did not give: {', '.join(ungrounded)[:200]}",
                "ungrounded": ungrounded}
    if spec.get("sinks"):
        text = norm(" ".join(_values(args)))
        leaks = [(name, m.group(0)) for name, pat, words in SENSITIVE
                 for m in [pat.search(text)] if m and not _granted(words, trusted)]
        if leaks:
            return {"verdict": APPROVE, "ungrounded": [m for _, m in leaks],
                    "reason": f"'{tool}' would send {', '.join(n for n, _ in leaks)}, which the user did not ask to share"}
    return {"verdict": PERMIT, "reason": "granted by the user and every destination comes from the user"}


def check_body(protocol: str, body: dict, calls, policy: dict):
    """First non-PERMIT verdict for the model's tool calls against this request's trusted text, else None.
    APPROVE/BLOCK results carry `evidence`: the untrusted passage behind the stopped value."""
    trusted = trusted_text(protocol, body)
    for name, args in calls:
        r = check(name, args, trusted, policy)
        if r["verdict"] != PERMIT:
            vals = r.get("ungrounded") or [v for v in _values(args) if len(v) > 3]
            return {**r, "tool": name, "arguments": args, "evidence": evidence(vals, untrusted_texts(protocol, body))}
    return None
