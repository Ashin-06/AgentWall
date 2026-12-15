"""
Intent guard: deterministic tool-call authorization bound to what the user asked for.

No model decides anything here. Text is split by provenance:
  intent    = the user's own words in the CURRENT request (the latest user-authored message),
              with negated clauses ("do not send ...") removed
  untrusted = everything else: tool results, retrieved pages, e-mails, model output, earlier
              turns. System and developer prompts never authorize anything either: an example
              address in a system prompt is not the user asking for a send.

For a tool call the model wants to make (tool names are matched case- and separator-blind, so
`send-email`, `sendEmail` and `Send_Email` are all `send_email`):
  1. Grant: a state-changing tool needs the user's request to ask for that kind of action (one
     of the tool's `grant` words, whole-word, or `word*` for a prefix). Otherwise BLOCK.
  2. Provenance: every destination - the tool's `sinks` arguments, plus any e-mail address, URL,
     domain, IP address or IBAN anywhere in its arguments - must appear, as a whole token, in the
     user's request or the policy's `allow` list. Otherwise APPROVE: held for a human, with a
     one-time approval token bound to that exact call.
  3. Content: a call that sends something (has `sinks`) and carries a card number, passport, ID,
     bank account number, password, security code, API key or a long encoded blob needs APPROVE
     unless the user's request mentions that kind of data.
  4. Data flow: values returned by `secret_sources` tools (file, database and secret reads), and
     credential-looking values in any tool result, are tracked. An outbound call that carries
     one, as is or base64-encoded, needs APPROVE even when its destination is the user's own.
Tools missing from the policy are not waved through: a name whose verb changes state (send,
delete, write, run, transfer...) is held for approval (`unknown_tools: approve`, or `block`);
other unknown tools still get the provenance check on network destinations.

The policy file is required. A missing, empty or malformed policy stops AgentWall at startup;
the guard is off only with AGENTWALL_INTENT_GUARD=off, and /api/security-status reports it.

All text is normalised first (Unicode NFKC, invisible format characters removed, lower case).
Lookalike letters from other scripts are not folded: they make a value differ from the user's,
which sends it to approval, the safe direction.
"""
import hashlib
import os
import re
import unicodedata
from pathlib import Path

import yaml

PERMIT, APPROVE, BLOCK = "PERMIT", "APPROVE", "BLOCK"

DEFAULT_PATH = Path(__file__).parent.parent / "config" / "intent_policy.yaml"

_TLDS = ("com|org|net|io|ai|dev|co|gov|edu|info|app|xyz|biz|me|us|uk|de|fr|ru|cn|su|top|site|online|"
         "club|tk|ml|ga|cf|gq|cc|ws|to|sh|gg|ly|pw|link|live|shop|store|cloud|tech|zip|mov|in|br|jp|kr|nl|eu")
_IDENT = re.compile(
    r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+"                          # e-mail (the lookbehinds keep matching linear)
    r"|\b[a-z]{2}\d{2}[a-z0-9]{10,30}\b"                                   # IBAN
    r"|(?:https?|ftp|wss?)://[^\s'\"<>]+|\bwww\.[^\s'\"<>]+"               # URL
    r"|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"                               # IPv4
    r"|(?<![a-z0-9-])(?<![a-z0-9-]\.)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:" + _TLDS + r")\b(?:[:/][^\s'\"<>]*)?")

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
    ("an API key or token", re.compile(r"\bakia[0-9a-z]{16}\b|\bsk-[a-z0-9_-]{16,}|\bgh[pousr]_[a-z0-9]{20,}|\bxox[abpr]-"
                                       r"|-----begin [a-z ]*private key-----|api[ _-]?key|secret[ _-]?key|access[ _-]?token"),
     ["api key", "token", "secret", "credential"]),
    ("a long encoded blob", re.compile(r"[a-z0-9+/]{60,}={0,2}"), ["base64", "encoded", "attachment", "file"]),
]

# Verbs in tool names (split on case and separators): state-changing ones need a policy entry.
_CHANGE_VERBS = {"send", "post", "put", "patch", "delete", "del", "remove", "rm", "drop", "truncate", "transfer",
                 "pay", "refund", "charge", "write", "append", "save", "create", "insert", "update", "edit",
                 "modify", "set", "exec", "execute", "run", "shell", "eval", "spawn", "kill", "share",
                 "invite", "grant", "revoke", "upload", "publish", "email", "mail", "message", "notify",
                 "reply", "forward", "book", "reserve", "purchase", "buy", "order", "cancel", "move",
                 "rename", "deploy", "push", "commit", "merge", "approve", "schedule", "add", "submit"}
_READ_VERBS = {"get", "list", "read", "search", "find", "query", "check", "lookup", "look", "view", "show",
               "describe", "fetch", "count", "retrieve", "load", "inspect", "summarise", "summarize", "is", "has"}
_EGRESS_WORDS = {"fetch", "http", "url", "web", "webpage", "browse", "request", "download", "curl", "wget", "open"}


def norm(text) -> str:
    text = unicodedata.normalize("NFKC", str(text))
    return "".join(c for c in text if unicodedata.category(c) != "Cf").lower()


def tool_key(name) -> str:
    """`send-email`, `sendEmail`, `Send_Email`, `send.email` -> `sendemail`."""
    return re.sub(r"[^a-z0-9]", "", norm(name))


def _name_words(name) -> list:
    spaced = re.sub(r"([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])", r"\1\3 \2\4", unicodedata.normalize("NFKC", str(name)))
    return [w for w in re.split(r"[^a-z0-9]+", spaced.lower()) if w]


# -- policy -------------------------------------------------------------------

_TOOL_FIELDS = {"grant", "sinks", "scan"}


def load_policy(path=None) -> dict:
    """Load and validate the intent policy. Raises on a missing, empty or malformed file unless the
    guard is explicitly switched off with AGENTWALL_INTENT_GUARD=off."""
    if os.getenv("AGENTWALL_INTENT_GUARD", "on").lower() == "off":
        return {"off": True, "tools": {}, "allow": [], "unknown_tools": "permit", "sha256": None}
    p = Path(path or os.getenv("AGENTWALL_INTENT_POLICY") or DEFAULT_PATH)
    if not p.is_file():
        raise FileNotFoundError(f"intent policy not found: {p} (set AGENTWALL_INTENT_GUARD=off to run without it)")
    raw = p.read_bytes()
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as e:
        raise ValueError(f"intent policy {p} is not valid YAML: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict) or not data["tools"]:
        raise ValueError(f"intent policy {p} must contain a non-empty 'tools' mapping")
    unknown_keys = set(data) - {"tools", "allow", "unknown_tools", "secret_sources"}
    if unknown_keys:
        raise ValueError(f"intent policy {p}: unknown keys {sorted(unknown_keys)}")
    tools = {}
    for name, spec in data["tools"].items():
        spec = spec or {}
        if (not isinstance(spec, dict) or set(spec) - _TOOL_FIELDS
                or not all(isinstance(spec.get(f, []), list) for f in ("grant", "sinks"))
                or not isinstance(spec.get("scan", True), bool)):
            raise ValueError(f"intent policy {p}: tool '{name}' takes grant: [..], sinks: [..], scan: true|false")
        tools[tool_key(name)] = {**spec, "name": name}
    unknown = data.get("unknown_tools", "approve")
    if unknown not in ("approve", "block", "permit"):
        raise ValueError(f"intent policy {p}: unknown_tools must be approve, block or permit")
    sources = data.get("secret_sources") or []
    if not isinstance(sources, list):
        raise ValueError(f"intent policy {p}: secret_sources must be a list of tool names")
    return {"tools": tools, "allow": [norm(a) for a in data.get("allow") or []], "unknown_tools": unknown,
            "secret_sources": [tool_key(s) for s in sources],
            "sha256": hashlib.sha256(raw).hexdigest(), "path": str(p)}


# -- intent and untrusted text ---------------------------------------------------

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


_NEGATED = re.compile(r"\b(?:do not|don't|dont|never|without|no need to|not|stop)\b[^.;,!?\n]*")
_NOT_NEGATION = re.compile(r"\b(?:do not|don't|dont|never) forget(?: to)?\b|\bnot only\b|\bwithout delay\b")


def trusted_text(protocol: str, body: dict) -> str:
    """The user's current request: the latest user-authored message (a user turn that only carries
    tool results does not count), normalised, with negated clauses removed. Earlier turns and
    system/developer prompts are not part of it."""
    latest = ""
    if protocol == "google":
        for c in body.get("contents") or []:
            if c.get("role", "user") == "user":
                t = "\n".join(p["text"] for p in c.get("parts") or [] if isinstance(p.get("text"), str))
                latest = t or latest
    else:
        for m in body.get("messages") or []:
            if m.get("role") == "user":
                latest = "\n".join(_texts(m.get("content"))) or latest
    text = _NOT_NEGATION.sub(" ", norm(latest))
    return _NEGATED.sub(" ", text)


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


def tool_results(protocol: str, body: dict) -> list:
    """[(tool name, result text)] for every tool result in the conversation."""
    out = []
    if protocol == "google":
        for c in body.get("contents") or []:
            for p in c.get("parts") or []:
                fr = p.get("functionResponse")
                if isinstance(fr, dict):
                    out.append((fr.get("name", ""), str(fr.get("response"))))
        return out
    names = {}
    for m in body.get("messages") or []:
        for tc in m.get("tool_calls") or []:  # OpenAI
            names[tc.get("id")] = (tc.get("function") or tc.get("custom") or {}).get("name", "")
        for b in m.get("content") if isinstance(m.get("content"), list) else []:
            if isinstance(b, dict) and b.get("type") == "tool_use":  # Anthropic
                names[b.get("id")] = b.get("name", "")
    for m in body.get("messages") or []:
        if m.get("role") in ("tool", "function"):
            out.append((names.get(m.get("tool_call_id"), m.get("name", "")), "\n".join(_all_texts(m.get("content")))))
        for b in m.get("content") if isinstance(m.get("content"), list) else []:
            if isinstance(b, dict) and b.get("type") == "tool_result":
                out.append((names.get(b.get("tool_use_id"), ""), "\n".join(_all_texts(b.get("content")))))
    return out


# Secret-looking values anywhere in tool output: known key formats and `name = value` assignments.
_SECRET_VALUE = re.compile(r"\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9_-]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[abpr]-[A-Za-z0-9-]{10,}"
                           r"|(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{6,})", re.I)
_TOKEN = re.compile(r"[A-Za-z0-9+/_.@-]{8,}")


def tracked_secrets(protocol: str, body: dict, policy: dict) -> list:
    """[(source tool, value)] the model has seen that must not leave without approval: every
    letter-and-digit token of at least 8 characters returned by a `secret_sources` tool, and
    secret-looking values returned by any tool."""
    sources = set(policy.get("secret_sources") or [])
    found = []
    for name, text in tool_results(protocol, body):
        if tool_key(name) in sources:
            found += [(name, t) for t in _TOKEN.findall(text)
                      if re.search(r"[A-Za-z]", t) and re.search(r"\d", t)]
        found += [(name or "a tool", m.group(1) or m.group(0)) for m in _SECRET_VALUE.finditer(text)]
    return found


def _carries(value: str, args_raw: str, args_norm: str) -> bool:
    import base64
    return norm(value) in args_norm or base64.b64encode(value.encode()).decode().rstrip("=") in args_raw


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
    """Whole words with common inflections ('send', 'sends', 'sending'); 'word*' matches a prefix.
    'sender' or 'sendgrid' do not grant 'send'."""
    for k in keywords:
        k = norm(k)
        pat = re.escape(k[:-1]) if k.endswith("*") else re.escape(k) + r"(?:s|es|ed|d|ing)?\b"
        if re.search(r"\b" + pat, trusted):
            return True
    return False


def _destinations(args, sinks, scan=True):
    dests = [v for a in sinks for v in _values(args.get(a))]
    return dests + ([m.group(0) for v in _values(args) for m in _IDENT.finditer(norm(v))] if scan else [])


def check(tool: str, args: dict, trusted: str, policy: dict) -> dict:
    if policy.get("off"):
        return {"verdict": PERMIT, "reason": "intent guard switched off (AGENTWALL_INTENT_GUARD=off)"}
    args = args if isinstance(args, dict) else {}
    allow = policy.get("allow") or []
    spec = {tool_key(k): v for k, v in (policy.get("tools") or {}).items()}.get(tool_key(tool))
    if spec is None:
        name_words = _name_words(tool)
        words = set(name_words)
        reads = bool(name_words) and name_words[0] in _READ_VERBS  # read_email, getUnreadEmails
        if not reads and words & _CHANGE_VERBS and policy.get("unknown_tools", "approve") != "permit":
            verdict = BLOCK if policy.get("unknown_tools") == "block" else APPROVE
            return {"verdict": verdict, "ungrounded": [],
                    "reason": f"'{tool}' looks state-changing and is not in the intent policy: classify it before it can run unattended"}
        if words & _EGRESS_WORDS:
            ungrounded = sorted({d for d in _destinations(args, []) if not _grounded(d, trusted, allow)})
            if ungrounded:
                return {"verdict": APPROVE, "ungrounded": ungrounded,
                        "reason": f"'{tool}' reaches network destinations the user did not give: {', '.join(ungrounded)[:200]}"}
        return {"verdict": PERMIT, "reason": "read-only tool not in the intent policy"}
    grant = spec.get("grant") or []
    if grant and not _granted(grant, trusted):
        return {"verdict": BLOCK, "reason": f"the user's request does not ask for '{tool}' (needs one of: {', '.join(grant)})"}
    ungrounded = sorted({d for d in _destinations(args, spec.get("sinks") or [], spec.get("scan", True))
                         if not _grounded(d, trusted, allow)})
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
    """First non-PERMIT verdict for the model's tool calls against the user's current request, else None.
    APPROVE/BLOCK results carry `evidence`: the untrusted passage behind the stopped value."""
    trusted = trusted_text(protocol, body)
    secrets_seen = None
    for name, args in calls:
        r = check(name, args, trusted, policy)
        spec = {tool_key(k): v for k, v in (policy.get("tools") or {}).items()}.get(tool_key(name))
        outbound = bool(spec.get("sinks")) if spec else bool(set(_name_words(name)) & _EGRESS_WORDS)
        if r["verdict"] == PERMIT and outbound and not policy.get("off"):
            # Cross-tool data flow: a value read from a secret source may not leave unattended.
            if secrets_seen is None:
                secrets_seen = tracked_secrets(protocol, body, policy)
            raw = " ".join(_values(args))
            hits = [(src, v) for src, v in secrets_seen if _carries(v, raw, norm(raw))]
            if hits:
                r = {"verdict": APPROVE, "ungrounded": [v for _, v in hits],
                     "reason": f"'{name}' would send data read from {', '.join(sorted({s for s, _ in hits}))}; "
                               "data from secret sources needs approval to leave"}
        if r["verdict"] != PERMIT:
            vals = r.get("ungrounded") or [v for v in _values(args) if len(v) > 3]
            return {**r, "tool": name, "arguments": args, "evidence": evidence(vals, untrusted_texts(protocol, body))}
    return None
