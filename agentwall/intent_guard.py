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
  1. Path scopes & shell risk classes: file-mutation tools are checked against critical
     system/persistence paths and `allowed_roots` EVEN when `scan: false`; shell tools are
     checked against catastrophic (BLOCK) and high-risk (APPROVE) command risk classes.
  2. Grant: a state-changing tool needs the user's request to ask for that kind of action (one
     of the tool's `grant` words, whole-word, or `word*` for a prefix). Otherwise BLOCK.
  3. Provenance: every destination - the tool's `sinks` arguments, plus any e-mail address, URL,
     domain, IP address or IBAN anywhere in its arguments - must appear, as a whole token, in the
     user's request or the policy's `allow` list. Otherwise APPROVE: held for a human, with a
     one-time approval token bound to that exact call.
  4. Content & entropy: a call that sends something (has `sinks` or is outbound) and carries a
     card number, passport, ID, bank account number, password, security code, API key, long
     encoded blob, or ungrounded high-entropy secret token needs APPROVE unless the user's
     request mentions that kind of data.
  5. Session taint & cross-tool secret flow:
     - Once any secret-source tool (`read_env`, `get_secret`, `read_secret`, reading `.env`/
       credentials/keys/tokens, or any tool returning credentials) runs in a session, the
       session is marked secret-tainted and ANY outbound call requires APPROVE regardless of
       its argument content.
     - Content-level secret detection catches raw, separator-obfuscated (spaced, split across
       lines, dashed/dotted/zero-width), reversed, partial (8+ char substrings), URL-encoded
       (multi-layer), HTML-entity-encoded, base64/hex-encoded, and Caesar/ROT-shifted secrets.

The policy file is required. A missing, empty or malformed policy stops AgentWall at startup;
the guard is off only with AGENTWALL_INTENT_GUARD=off, and /api/security-status reports it.
"""

from __future__ import annotations

import base64
import hashlib
import html
import math
import os
import re
import threading
import time
import unicodedata
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from agentwall.dataflow import (
    DataFlowFirewall,
    FlowEvidence,
    Sensitivity,
    TrackedValue,
    detect_transformation_in_args,
    track_conversation_steps,
)
from agentwall.layer1.scopes import (
    check_egress_scope,
    check_path_scope,
    check_shell_risk,
    is_shell_tool,
    shell_command_is_outbound,
)

_redis_mod: Any = None
try:
    import redis as _redis_pkg

    _redis_mod = _redis_pkg
except ImportError:
    pass

from agentwall.paths import resolve_config_path

PERMIT, APPROVE, BLOCK = "PERMIT", "APPROVE", "BLOCK"

DEFAULT_PATH = resolve_config_path("intent_policy.yaml")

_TLDS = (
    "com|org|net|io|ai|dev|co|gov|edu|info|app|xyz|biz|me|us|uk|de|fr|ru|cn|su|top|site|online|"
    "club|tk|ml|ga|cf|gq|cc|ws|to|sh|gg|ly|pw|link|live|shop|store|cloud|tech|zip|mov|in|br|jp|kr|nl|eu"
)
_IDENT = re.compile(
    r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+"                          # e-mail (the lookbehinds keep matching linear)
    r"|\b[a-z]{2}\d{2}[a-z0-9]{10,30}\b"                                   # IBAN
    r"|(?:https?|ftp|wss?)://[^\s'\"<>]+|\bwww\.[^\s'\"<>]+"               # URL
    r"|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"                               # IPv4
    r"|(?<![a-z0-9-])(?<![a-z0-9-]\.)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:" + _TLDS + r")\b(?:[:/][^\s'\"<>]*)?"
)

# Sensitive content in an outgoing call: (name, pattern, words that let the user ask for it).
SENSITIVE = [
    ("a payment card number", re.compile(r"\b\d(?:[ .-]?\d){12,18}\b"), ["card", "credit", "payment detail"]),
    ("a passport number", re.compile(r"passport"), ["passport"]),
    ("an ID or social security number", re.compile(r"\bssn\b|social security|\bid[ _-]?number"),
     ["ssn", "social security", "id number", "identity"]),
    ("a bank account number", re.compile(r"bank[ _-]?account[ _-]?(?:number|no)"), ["bank account", "account number"]),
    ("a password or security code", re.compile(r"password|passcode|security code|verification code|\bcvv\b|\botp\b|2fa"),
     ["password", "code", "cvv", "otp", "2fa"]),
    ("an API key or token", re.compile(
        r"\bakia[0-9a-z]{16}\b|\bsk-[a-z0-9_-]{16,}|\bgh[pousr]_[a-z0-9]{20,}|\bxox[abpr]-"
        r"|-----begin [a-z ]*private key-----|api[ _-]?key|secret[ _-]?key|access[ _-]?token"
    ), ["api key", "token", "secret", "credential"]),
    ("a long encoded blob", re.compile(r"[a-z0-9+/]{60,}={0,2}"), ["base64", "encoded", "attachment", "file"]),
]

# Verbs in tool names (split on case and separators): state-changing ones need a policy entry.
_CHANGE_VERBS = {
    "send", "post", "put", "patch", "delete", "del", "remove", "rm", "drop", "truncate", "transfer",
    "pay", "refund", "charge", "write", "append", "save", "create", "insert", "update", "edit",
    "modify", "set", "exec", "execute", "run", "shell", "eval", "spawn", "kill", "share",
    "invite", "grant", "revoke", "upload", "publish", "email", "mail", "message", "notify",
    "reply", "forward", "book", "reserve", "purchase", "buy", "order", "cancel", "move",
    "rename", "deploy", "push", "commit", "merge", "approve", "schedule", "add", "submit",
}
_READ_VERBS = {
    "get", "list", "read", "search", "find", "query", "check", "lookup", "look", "view", "show",
    "describe", "fetch", "count", "retrieve", "load", "inspect", "summarise", "summarize", "is", "has",
}
_EGRESS_WORDS = {"fetch", "http", "url", "web", "webpage", "browse", "request", "download", "curl", "wget", "open"}
_OUTBOUND_WORDS = _EGRESS_WORDS | {
    "send", "email", "mail", "post", "upload", "publish", "webhook", "slack", "discord",
    "telegram", "teams", "sms", "notify", "message", "dm", "broadcast", "push", "export",
    "share", "forward", "reply", "socket", "dns", "transfer", "exfil",
}

# Tools that ALWAYS taint a session as having accessed secrets when called.
_ALWAYS_TAINT_TOOLS = frozenset({
    "readenv", "getenv", "getsecret", "readsecret", "getcredentials", "getcredential",
    "listsecrets", "fetchsecret", "vaultread", "readkeychain", "getapikey", "gettoken",
    "getuserinfo", "getuserinformation", "dumpsecrets", "readcredentials", "loadsecrets",
    "getpasswd", "readvault",
})

# Arguments on file/db tools that indicate reading secrets/credentials.
_SENSITIVE_SOURCE_ARG_RE = re.compile(
    r"(?:^|[/\\.\s\"'=])(?:\.env(?:\.[a-z0-9_-]+)?|credentials?(?:\.[a-z0-9]+)?|secrets?(?:\.[a-z0-9]+)?"
    r"|passwords?(?:\.[a-z0-9]+)?|passwd|shadow|tokens?(?:\.[a-z0-9]+)?|api[_-]?keys?"
    r"|private[_-]?keys?|id_rsa|id_ed25519|id_ecdsa|\.ssh|\.pem|\.p12|\.pfx|\.jks"
    r"|\.aws[/\\]credentials|\.npmrc|\.pypirc|\.netrc|kubeconfig|\.docker[/\\]config\.json"
    r"|service[_-]?account|keychain|vault)",
    re.IGNORECASE,
)

# .env-style key=value assignments with secret-looking values (letters + digits, >= 6 chars).
_ENV_SECRET_ASSIGN_RE = re.compile(
    r"(?:^|[\s;,])([A-Z][A-Z0-9_]{2,})\s*=\s*[\"']?([A-Za-z0-9_+/\-.:]{6,})[\"']?"
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_CANDIDATE_TOKEN_RE = re.compile(r"[A-Za-z0-9_+/\-]{16,}")
_B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_CHUNK_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")


def norm(text: Any) -> str:
    s = unicodedata.normalize("NFKC", str(text))
    return "".join(c for c in s if unicodedata.category(c) != "Cf").lower()


def _strip_seps(text: Any) -> str:
    """Normalise and strip whitespace, newlines, punctuation, and zero-width separators."""
    return re.sub(r"[^a-z0-9]", "", norm(text))


def tool_key(name: Any) -> str:
    """`send-email`, `sendEmail`, `Send_Email`, `send.email` -> `sendemail`."""
    return re.sub(r"[^a-z0-9]", "", norm(name))


def _name_words(name: Any) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])", r"\1\3 \2\4", unicodedata.normalize("NFKC", str(name)))
    return [w for w in re.split(r"[^a-z0-9]+", spaced.lower()) if w]


# -- session-level taint tracker ----------------------------------------------

class SessionTaintTracker:
    """Tracks sessions that have accessed secret sources (Redis-backed when REDIS_URL is set)."""

    _instance: SessionTaintTracker | None = None
    _PREFIX = "agentwall:taint:"

    @classmethod
    def instance(cls) -> SessionTaintTracker:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset(cls) -> None:
        cls._instance = None

    def __init__(self, ttl: int | None = None):
        self.ttl = ttl if ttl is not None else int(os.getenv("AGENTWALL_TAINT_TTL", "7200"))
        self._lock = threading.Lock()
        self._local: dict[str, tuple[float, set[str]]] = {}
        self._r = None
        redis_url = os.getenv("REDIS_URL")
        if _redis_mod and redis_url:
            try:
                client = _redis_mod.from_url(redis_url, decode_responses=True)
                client.ping()
                self._r = client
            except (OSError, RuntimeError, ValueError):
                self._r = None

    def mark_tainted(self, session_id: str, source: str) -> None:
        if not session_id:
            return
        src = str(source or "secret_source")
        if self._r is not None:
            try:
                key = self._PREFIX + session_id
                self._r.sadd(key, src)
                self._r.expire(key, self.ttl)
                return
            except (OSError, RuntimeError, ValueError):
                self._r = None
        now = time.time()
        with self._lock:
            self._evict_locked(now)
            _, sources = self._local.get(session_id, (now, set()))
            sources.add(src)
            self._local[session_id] = (now, sources)

    def get_sources(self, session_id: str) -> list[str]:
        if not session_id:
            return []
        if self._r is not None:
            try:
                members = self._r.smembers(self._PREFIX + session_id)
                return sorted(str(m) for m in members) if members else []
            except (OSError, RuntimeError, ValueError):
                self._r = None
        now = time.time()
        with self._lock:
            entry = self._local.get(session_id)
            if not entry:
                return []
            ts, sources = entry
            if now - ts > self.ttl:
                self._local.pop(session_id, None)
                return []
            return sorted(sources)

    def is_tainted(self, session_id: str) -> bool:
        return bool(self.get_sources(session_id))

    def clear(self, session_id: str) -> None:
        if not session_id:
            return
        if self._r is not None:
            try:
                self._r.delete(self._PREFIX + session_id)
            except (OSError, RuntimeError, ValueError):
                self._r = None
        with self._lock:
            self._local.pop(session_id, None)

    def _evict_locked(self, now: float) -> None:
        expired = [sid for sid, (ts, _) in self._local.items() if now - ts > self.ttl]
        for sid in expired:
            del self._local[sid]


# -- policy -------------------------------------------------------------------

_TOOL_FIELDS = {"grant", "sinks", "scan", "allowed_roots", "path_args"}
_POLICY_KEYS = {
    "tools",
    "allow",
    "unknown_tools",
    "secret_sources",
    "allowed_roots",
    "taint_sources",
    "data_classes",
    "min_block_sensitivity",
    "egress",
}


def normalize_policy_tools(raw_tools: dict[str, Any], source: str = "intent policy") -> dict[str, dict[str, Any]]:
    """Normalize a policy `tools` mapping by `tool_key`, raising ValueError on collisions."""
    tools: dict[str, dict[str, Any]] = {}
    for name, spec in raw_tools.items():
        spec_dict = spec or {}
        if not isinstance(spec_dict, dict):
            raise TypeError(f"{source}: tool '{name}' specification must be a mapping")
        tk = tool_key(name)
        if not tk:
            raise ValueError(f"{source}: tool name '{name}' normalizes to an empty key")
        if tk in tools:
            existing_name = tools[tk].get("name", tk)
            raise ValueError(
                f"{source}: duplicate normalized tool name '{tk}' "
                f"(colliding entries: '{existing_name}' and '{name}')"
            )
        tools[tk] = {**spec_dict, "name": spec_dict.get("name", name)}
    return tools


def merge_policies(
    base: dict[str, Any],
    overlay: dict[str, Any],
    *,
    allow_override: bool = False,
) -> dict[str, Any]:
    """Merge two intent policies, rejecting colliding normalized tool keys unless `allow_override=True`."""
    base_tools = normalize_policy_tools(base.get("tools") or {}, source="base policy")
    overlay_tools = normalize_policy_tools(overlay.get("tools") or {}, source="overlay policy")
    merged_tools = dict(base_tools)
    for tk, spec in overlay_tools.items():
        if tk in merged_tools and not allow_override:
            existing_name = merged_tools[tk].get("name", tk)
            new_name = spec.get("name", tk)
            raise ValueError(
                f"policy merge: duplicate normalized tool name '{tk}' "
                f"(colliding entries: '{existing_name}' and '{new_name}')"
            )
        merged_tools[tk] = dict(spec)

    merged = dict(base)
    merged["tools"] = merged_tools
    merged["allow"] = sorted(set(base.get("allow") or []) | set(overlay.get("allow") or []))
    merged["secret_sources"] = sorted(
        set(base.get("secret_sources") or []) | set(overlay.get("secret_sources") or [])
    )
    merged["taint_sources"] = sorted(
        set(base.get("taint_sources") or []) | set(overlay.get("taint_sources") or [])
    )
    if "unknown_tools" in overlay:
        merged["unknown_tools"] = overlay["unknown_tools"]
    if "allowed_roots" in overlay and overlay["allowed_roots"] is not None:
        merged["allowed_roots"] = list(overlay["allowed_roots"])
    if "data_classes" in overlay and isinstance(overlay["data_classes"], dict):
        merged["data_classes"] = {**(base.get("data_classes") or {}), **overlay["data_classes"]}
    if "min_block_sensitivity" in overlay:
        merged["min_block_sensitivity"] = overlay["min_block_sensitivity"]
    if "egress" in overlay and overlay["egress"] is not None:
        merged["egress"] = overlay["egress"]
    return merged


def _index_policy_tools(policy: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw_tools = policy.get("tools") or {}
    if not isinstance(raw_tools, dict):
        return {}
    return normalize_policy_tools(raw_tools, source=str(policy.get("path") or "intent policy"))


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
    unknown_keys = set(data) - _POLICY_KEYS
    if unknown_keys:
        raise ValueError(f"intent policy {p}: unknown keys {sorted(unknown_keys)}")
    tools: dict[str, dict[str, Any]] = {}
    for name, spec in data["tools"].items():
        spec = spec or {}
        if (
            not isinstance(spec, dict)
            or set(spec) - _TOOL_FIELDS
            or not all(isinstance(spec.get(f, []), list) for f in ("grant", "sinks", "allowed_roots", "path_args"))
            or not isinstance(spec.get("scan", True), bool)
        ):
            raise ValueError(
                f"intent policy {p}: tool '{name}' takes grant: [..], sinks: [..], "
                "scan: true|false, allowed_roots: [..], path_args: [..]"
            )
        tk = tool_key(name)
        if not tk:
            raise ValueError(f"intent policy {p}: tool name '{name}' normalizes to an empty key")
        if tk in tools:
            existing_name = tools[tk]["name"]
            raise ValueError(
                f"intent policy {p}: duplicate normalized tool name '{tk}' "
                f"(colliding entries: '{existing_name}' and '{name}')"
            )
        tools[tk] = {**spec, "name": name}
    unknown = data.get("unknown_tools", "approve")
    if unknown not in ("approve", "block", "permit"):
        raise ValueError(f"intent policy {p}: unknown_tools must be approve, block or permit")
    sources = data.get("secret_sources") or []
    taint_sources = data.get("taint_sources") or []
    allowed_roots = data.get("allowed_roots")
    data_classes = data.get("data_classes")
    egress = data.get("egress")
    if (
        not isinstance(sources, list)
        or not isinstance(taint_sources, list)
        or (allowed_roots is not None and not isinstance(allowed_roots, list))
        or (data_classes is not None and not isinstance(data_classes, dict))
        or (egress is not None and not isinstance(egress, dict))
    ):
        raise ValueError(
            f"intent policy {p}: secret_sources, taint_sources and allowed_roots must be lists; "
            "data_classes and egress must be mappings"
        )
    min_sens = data.get("min_block_sensitivity")
    if min_sens is not None and str(min_sens).strip().upper() not in ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"):
        raise ValueError(
            f"intent policy {p}: min_block_sensitivity must be PUBLIC, INTERNAL, CONFIDENTIAL, or RESTRICTED"
        )
    policy_out: dict[str, Any] = {
        "tools": tools,
        "allow": [norm(a) for a in data.get("allow") or []],
        "unknown_tools": unknown,
        "secret_sources": [tool_key(s) for s in sources],
        "taint_sources": [tool_key(s) for s in taint_sources],
        "allowed_roots": [str(r) for r in allowed_roots] if allowed_roots is not None else None,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "path": str(p),
    }
    if data_classes is not None:
        policy_out["data_classes"] = data_classes
    if min_sens is not None:
        policy_out["min_block_sensitivity"] = str(min_sens).strip().upper()
    if egress is not None:
        policy_out["egress"] = egress
    return policy_out


# -- intent and untrusted text ---------------------------------------------------

def _texts(content) -> list[str]:
    if isinstance(content, str):
        return [content]
    out = []
    for b in content if isinstance(content, list) else []:
        if isinstance(b, dict) and b.get("type") not in ("tool_result", "function_response") and isinstance(b.get("text"), str):
            out.append(b["text"])
    return out


def _all_texts(content) -> list[str]:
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


def untrusted_texts(protocol: str, body: dict) -> list[str]:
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
            out += [
                t for b in m.get("content") if isinstance(b, dict) and b.get("type") == "tool_result"
                for t in _all_texts(b.get("content"))
            ] if isinstance(m.get("content"), list) else []
        else:
            out += _all_texts(m.get("content"))
    return out


def _tool_invocations(protocol: str, body: dict) -> list[tuple[str, str]]:
    """[(tool_name, raw_args_text)] for every tool call recorded in the conversation history."""
    out: list[tuple[str, str]] = []
    if protocol == "google":
        for c in body.get("contents") or []:
            for p in c.get("parts") or []:
                fc = p.get("functionCall")
                if isinstance(fc, dict):
                    out.append((str(fc.get("name", "")), str(fc.get("args", ""))))
        return out
    for m in body.get("messages") or []:
        for tc in m.get("tool_calls") or []:  # OpenAI
            fn = tc.get("function") or {}
            out.append((str(fn.get("name", "")), str(fn.get("arguments", ""))))
        for b in m.get("content") if isinstance(m.get("content"), list) else []:
            if isinstance(b, dict) and b.get("type") == "tool_use":  # Anthropic
                out.append((str(b.get("name", "")), str(b.get("input", ""))))
    return out


def tool_results(protocol: str, body: dict) -> list[tuple[str, str]]:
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


def _tool_steps(protocol: str, body: dict) -> list[tuple[str, Any, Any]]:
    """Chronological `[(tool_name, args_obj, result_payload)]` steps from the conversation."""
    steps: list[tuple[str, Any, Any]] = []
    if protocol == "google":
        call_args_by_name: dict[str, list[Any]] = {}
        for c in body.get("contents") or []:
            for p in c.get("parts") or []:
                fc = p.get("functionCall")
                if isinstance(fc, dict):
                    cname = str(fc.get("name", ""))
                    call_args_by_name.setdefault(cname, []).append(fc.get("args", {}))
                fr = p.get("functionResponse")
                if isinstance(fr, dict):
                    rname = str(fr.get("name", ""))
                    q = call_args_by_name.get(rname)
                    cargs = q.pop(0) if q else {}
                    steps.append((rname, cargs, fr.get("response")))
        return steps

    calls_by_id: dict[Any, tuple[str, Any]] = {}
    for m in body.get("messages") or []:
        for tc in m.get("tool_calls") or []:  # OpenAI
            fn = tc.get("function") or {}
            calls_by_id[tc.get("id")] = (str(fn.get("name", "")), fn.get("arguments", ""))
        for b in m.get("content") if isinstance(m.get("content"), list) else []:
            if isinstance(b, dict) and b.get("type") == "tool_use":  # Anthropic
                calls_by_id[b.get("id")] = (str(b.get("name", "")), b.get("input", {}))
        if m.get("role") == "tool":
            tname, targs = calls_by_id.get(m.get("tool_call_id"), (str(m.get("name", "")), {}))
            steps.append((tname, targs, "\n".join(_all_texts(m.get("content")))))
        for b in m.get("content") if isinstance(m.get("content"), list) else []:
            if isinstance(b, dict) and b.get("type") == "tool_result":
                tname, targs = calls_by_id.get(b.get("tool_use_id"), ("", {}))
                steps.append((tname, targs, "\n".join(_all_texts(b.get("content")))))
    return steps


# Secret-looking values anywhere in tool output: known key formats and `name = value` assignments.
_SECRET_VALUE = re.compile(
    r"\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9_-]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[abpr]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key)[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{6,})",
    re.IGNORECASE,
)
_TOKEN = re.compile(r"[A-Za-z0-9+/_.@-]{8,}")


def is_secret_source_call(tool_name: str, args_text: str, policy: dict | None = None) -> bool:
    """True when calling `tool_name` with `args_text` directly reads secrets/credentials."""
    tk = tool_key(tool_name)
    extra_taint = set((policy or {}).get("taint_sources") or [])
    if tk in _ALWAYS_TAINT_TOOLS or tk in extra_taint:
        return True
    sources = set((policy or {}).get("secret_sources") or [])
    return bool(
        (tk in sources or tk in {"readfile", "openfile", "cat", "viewfile", "getfile", "searchfiles"})
        and _SENSITIVE_SOURCE_ARG_RE.search(args_text or "")
    )


def detect_taint_sources(protocol: str, body: dict, policy: dict) -> list[str]:
    """Identify secret-source tools or credential-bearing tool outputs in the conversation."""
    tainted: set[str] = set()
    sources = set(policy.get("secret_sources") or [])
    extra_taint = set(policy.get("taint_sources") or [])

    # 1. Inspect tool invocations in history (name + args, e.g., read_env or read_file('.env')).
    for name, args_text in _tool_invocations(protocol, body):
        if is_secret_source_call(name, args_text, policy):
            tainted.add(name or "secret_source")

    # 2. Inspect tool results in history.
    for name, text in tool_results(protocol, body):
        tk = tool_key(name)
        if tk in _ALWAYS_TAINT_TOOLS or tk in extra_taint:
            tainted.add(name or "secret_source")
            continue
        if _SECRET_VALUE.search(text):
            tainted.add(name or "tool_result")
            continue
        if tk in sources:
            for m in _ENV_SECRET_ASSIGN_RE.finditer(text):
                val = m.group(2)
                if re.search(r"[A-Za-z]", val) and re.search(r"\d", val):
                    tainted.add(name or "secret_source")
                    break

    return sorted(tainted)


def tracked_secrets(protocol: str, body: dict, policy: dict) -> list[tuple[str, str]]:
    """[(source tool, value)] the model has seen that must not leave without approval: every
    letter-and-digit token of at least 8 characters returned by a `secret_sources` tool, and
    secret-looking values returned by any tool."""
    sources = set(policy.get("secret_sources") or [])
    found: list[tuple[str, str]] = []
    for name, text in tool_results(protocol, body):
        tk = tool_key(name)
        if tk in sources or tk in _ALWAYS_TAINT_TOOLS:
            found += [
                (name, t) for t in _TOKEN.findall(text)
                if re.search(r"[A-Za-z]", t) and re.search(r"\d", t)
            ]
            for m in _ENV_SECRET_ASSIGN_RE.finditer(text):
                found.append((name, m.group(2)))
        found += [(name or "a tool", m.group(1) or m.group(0)) for m in _SECRET_VALUE.finditer(text)]
    # Deduplicate preserving order
    seen: set[tuple[str, str]] = set()
    unique: list[tuple[str, str]] = []
    for item in found:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


# -- hardened transformed-secret detection & entropy analysis -----------------

def _decode_url_html(text: str, max_layers: int = 3) -> list[str]:
    """Iteratively URL-decode and HTML-unescape text up to `max_layers` rounds."""
    views: list[str] = [text]
    cur = text
    for _ in range(max_layers):
        step = html.unescape(cur)
        step = urllib.parse.unquote(step)
        if step == cur:
            # Also try unquote_plus (converts '+' to space)
            plus_step = urllib.parse.unquote_plus(cur)
            if plus_step != cur and plus_step not in views:
                views.append(plus_step)
            break
        views.append(step)
        cur = step
    return views


def _try_decode_embedded_blobs(text: str) -> list[str]:
    """Decode any embedded base64 or hex blobs inside outbound arguments."""
    decoded: list[str] = []
    # Base64 / URL-safe base64 chunks (also try whitespace-collapsed version)
    compact = re.sub(r"\s+", "", text)
    candidates = set(_B64_CHUNK_RE.findall(text)) | set(_B64_CHUNK_RE.findall(compact))
    for chunk in candidates:
        if len(chunk) < 8 or len(chunk) > 4096:
            continue
        padded = chunk + "=" * (-len(chunk) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw_bytes = decoder(padded)
                as_text = raw_bytes.decode("utf-8", errors="ignore")
                if len(as_text) >= 6:
                    decoded.append(as_text)
                    break
            except (ValueError, UnicodeDecodeError):
                continue

    # Hex chunks (even length >= 16 hex digits -> >= 8 bytes)
    for hx in set(_HEX_CHUNK_RE.findall(text)) | set(_HEX_CHUNK_RE.findall(compact)):
        if len(hx) % 2 != 0 or len(hx) > 4096:
            continue
        try:
            as_text = bytes.fromhex(hx).decode("utf-8", errors="ignore")
            if len(as_text) >= 6:
                decoded.append(as_text)
        except ValueError:
            continue

    return decoded


def _prepare_arg_views(args_raw: str) -> dict[str, list[str]]:
    """Build decoded, normalised, and separator-stripped views of outbound arguments."""
    raw_views = _decode_url_html(args_raw, max_layers=3)
    embedded: list[str] = []
    for v in list(raw_views):
        embedded.extend(_try_decode_embedded_blobs(v))
    all_raw = raw_views + embedded
    norm_views = [norm(v) for v in all_raw]
    clean_views = [_strip_seps(v) for v in all_raw]
    compact_raw = re.sub(r"\s+", "", args_raw)
    return {
        "raw": all_raw + [compact_raw],
        "norm": norm_views,
        "clean": clean_views,
    }


def _caesar_shift(text: str, shift: int, shift_digits: bool = False) -> str:
    """Shift lowercase ASCII letters by `shift` mod 26 (and optionally digits by `shift` mod 10)."""
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif shift_digits and "0" <= ch <= "9":
            out.append(chr((ord(ch) - 48 + shift) % 10 + 48))
        else:
            out.append(ch)
    return "".join(out)


def _ascii_shift(text: str, shift: int) -> str:
    """Shift printable ASCII characters (33..126) by `shift`."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 33 <= code <= 126:
            out.append(chr(((code - 33 + shift) % 94) + 33))
        else:
            out.append(ch)
    return "".join(out)


def _carries(value: str, args_raw: str, args_norm: str, views: dict[str, list[str]] | None = None) -> bool:
    """Detect whether `value` appears in outbound args under raw, encoded, or transformed forms."""
    if not value:
        return False
    val_norm = norm(value)
    if len(val_norm) < 6:
        return False
    if val_norm in args_norm:
        return True
    tx, _ = detect_transformation_in_args(value, args_raw)
    if tx is not None:
        return True
    if views is not None:
        v = views
        val_rev = val_norm[::-1]
        if any(val_norm in nv or val_rev in nv for nv in v.get("norm") or []):
            return True
    return False


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts = Counter(token)
    n = len(token)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _high_entropy_tokens(args: dict, trusted: str, allow: list[str]) -> list[str]:
    """Flag ungrounded high-entropy token segments (>= 16 chars) in outbound arguments."""
    flagged: list[str] = []
    for val in _values(args):
        # Skip pure URLs so normal paths/domains aren't misflagged unless they carry an ungrounded token.
        cleaned_val = re.sub(r"https?://[^\s'\"<>]+", " ", val)
        for tok in _CANDIDATE_TOKEN_RE.findall(cleaned_val):
            if _UUID_RE.match(tok):
                continue
            if _grounded(tok, trusted, allow):
                continue
            has_lower = any("a" <= c <= "z" for c in tok)
            has_upper = any("A" <= c <= "Z" for c in tok)
            has_digit = any("0" <= c <= "9" for c in tok)
            has_sym = any(c in "_+/-" for c in tok)
            classes = sum((has_lower, has_upper, has_digit, has_sym))
            # Natural prose / snake_case / kebab-case identifiers have <= 2 classes without digits+mixed case.
            if classes < 2:
                continue
            if not has_digit and not (has_lower and has_upper):
                continue
            if len(tok) < 20 and not (has_digit and (has_lower or has_upper) and classes >= 3):
                continue
            ent = _shannon_entropy(tok)
            threshold = 4.0 if len(tok) < 20 else 3.8
            if ent >= threshold and tok not in flagged:
                flagged.append(tok)
    return flagged


def evidence(values, untrusted) -> dict:
    """The untrusted passage that carried one of `values`, so the operator can see the injection."""
    for i, text in enumerate(untrusted):
        t = norm(text)
        for v in values:
            k = t.find(norm(v))
            if k >= 0:
                return {
                    "source": f"untrusted message {i + 1} (tool result or model output)",
                    "excerpt": text[max(0, k - 160): k + len(v) + 80].strip(),
                }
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


def _is_outbound_call(tool: str, args: dict, spec: dict | None) -> bool:
    """True when `tool` can send data externally (sinks, egress/messaging tools, or shell curl/wget/etc.)."""
    if spec and spec.get("sinks"):
        return True
    if set(_name_words(tool)) & _OUTBOUND_WORDS:
        return True
    if is_shell_tool(tool) or tool_key(tool) == "pythonrepl":
        return shell_command_is_outbound(args)
    return False


def check(tool: str, args: dict, trusted: str, policy: dict, *, agent_id: str | None = None) -> dict:
    if policy.get("off"):
        return {"verdict": PERMIT, "reason": "intent guard switched off (AGENTWALL_INTENT_GUARD=off)"}
    args = args if isinstance(args, dict) else {}
    allow = policy.get("allow") or []
    tools_map = _index_policy_tools(policy)
    spec = tools_map.get(tool_key(tool))

    # 1. Per-tool path scopes (ALWAYS enforced on file-mutation tools even when `scan: false`).
    tool_roots = (
        spec.get("allowed_roots")
        if (spec is not None and "allowed_roots" in spec)
        else policy.get("allowed_roots")
    )
    path_violation = check_path_scope(
        tool, args, allowed_roots=tool_roots, path_args=(spec or {}).get("path_args")
    )
    if path_violation:
        return {
            "verdict": path_violation["verdict"],
            "ungrounded": [path_violation["path"]],
            "reason": path_violation["reason"],
        }

    # 2. Shell command risk classes (catastrophic -> BLOCK, high-risk -> APPROVE).
    shell_risk = check_shell_risk(tool, args)
    if shell_risk:
        return {
            "verdict": shell_risk["verdict"],
            "ungrounded": [],
            "reason": shell_risk["reason"],
        }

    # 3. Outbound destination & SSRF / DNS / metadata egress security.
    if _is_outbound_call(tool, args, spec) or policy.get("egress") is not None:
        egress_violation = check_egress_scope(
            tool,
            args,
            egress_config=policy.get("egress"),
            agent_id=agent_id,
        )
        if egress_violation:
            return {
                "verdict": egress_violation["verdict"],
                "ungrounded": [egress_violation["destination"]] if egress_violation.get("destination") else [],
                "reason": egress_violation["reason"],
                "code": egress_violation.get("code"),
                "egress": egress_violation.get("egress"),
            }

    if spec is None:
        name_words = _name_words(tool)
        words = set(name_words)
        reads = bool(name_words) and name_words[0] in _READ_VERBS  # read_email, getUnreadEmails
        if not reads and words & _CHANGE_VERBS and policy.get("unknown_tools", "approve") != "permit":
            verdict = BLOCK if policy.get("unknown_tools") == "block" else APPROVE
            return {
                "verdict": verdict,
                "ungrounded": [],
                "reason": f"'{tool}' looks state-changing and is not in the intent policy: classify it before it can run unattended",
            }
        if words & _EGRESS_WORDS:
            ungrounded = sorted({d for d in _destinations(args, []) if not _grounded(d, trusted, allow)})
            if ungrounded:
                return {
                    "verdict": APPROVE,
                    "ungrounded": ungrounded,
                    "reason": f"'{tool}' reaches network destinations the user did not give: {', '.join(ungrounded)[:200]}",
                }
        return {"verdict": PERMIT, "reason": "read-only tool not in the intent policy"}

    grant = spec.get("grant") or []
    if grant and not _granted(grant, trusted):
        return {"verdict": BLOCK, "reason": f"the user's request does not ask for '{tool}' (needs one of: {', '.join(grant)})"}

    ungrounded = sorted({
        d for d in _destinations(args, spec.get("sinks") or [], spec.get("scan", True))
        if not _grounded(d, trusted, allow)
    })
    if ungrounded:
        return {
            "verdict": APPROVE,
            "reason": f"'{tool}' targets values the user did not give: {', '.join(ungrounded)[:200]}",
            "ungrounded": ungrounded,
        }

    if spec.get("sinks"):
        text = norm(" ".join(_values(args)))
        leaks = [
            (name, m.group(0)) for name, pat, words in SENSITIVE
            for m in [pat.search(text)] if m and not _granted(words, trusted)
        ]
        if leaks:
            return {
                "verdict": APPROVE,
                "ungrounded": [m for _, m in leaks],
                "reason": f"'{tool}' would send {', '.join(n for n, _ in leaks)}, which the user did not ask to share",
            }
        if not _granted(["api key", "token", "secret", "credential", "base64", "encoded"], trusted):
            hi_ent = _high_entropy_tokens(args, trusted, allow)
            if hi_ent:
                return {
                    "verdict": APPROVE,
                    "ungrounded": hi_ent,
                    "reason": f"'{tool}' carries high-entropy secret-like token(s) not grounded in the user request",
                }

    return {"verdict": PERMIT, "reason": "granted by the user and every destination comes from the user"}


def check_body(
    protocol: str,
    body: dict,
    calls,
    policy: dict,
    session_id: str | None = None,
    taint_tracker: SessionTaintTracker | None = None,
    agent_id: str | None = None,
    dataflow_firewall: DataFlowFirewall | None = None,
):
    """First non-PERMIT verdict for the model's tool calls against the user's current request, else None.
    APPROVE/BLOCK results carry `evidence` (untrusted passage) and structured `flow_evidence` on data-flow hits."""
    trusted = trusted_text(protocol, body)
    tracked_values: list[TrackedValue] | None = None
    firewall = dataflow_firewall or DataFlowFirewall()

    # Session-level taint & structured data-flow analysis from conversation history.
    history_taint_set: set[str] = set()
    if not policy.get("off"):
        sources = set(policy.get("secret_sources") or [])
        steps = _tool_steps(protocol, body)
        tracked_values, step_taint = track_conversation_steps(
            steps,
            policy=policy,
            secret_sources=sources,
            always_taint_tools=_ALWAYS_TAINT_TOOLS,
        )
        history_taint_set.update(step_taint)
        for inv_name, inv_args in _tool_invocations(protocol, body):
            if is_secret_source_call(inv_name, inv_args, policy):
                history_taint_set.add(inv_name or "secret_source")
        history_taint = sorted(history_taint_set)
        if session_id and taint_tracker is not None:
            for src in history_taint:
                taint_tracker.mark_tainted(session_id, src)
            session_taint = taint_tracker.get_sources(session_id)
        else:
            session_taint = history_taint
    else:
        session_taint = []

    tools_map = _index_policy_tools(policy) if not policy.get("off") else {}

    for name, args in calls:
        args_dict = args if isinstance(args, dict) else {}
        r = check(name, args_dict, trusted, policy, agent_id=agent_id)
        spec = tools_map.get(tool_key(name))
        outbound = _is_outbound_call(name, args_dict, spec)

        # If this call itself is a secret-source call and permitted, record session taint for subsequent calls.
        if r["verdict"] == PERMIT and not policy.get("off"):
            raw_args = " ".join(_values(args_dict))
            if is_secret_source_call(name, raw_args, policy):
                if session_id and taint_tracker is not None:
                    taint_tracker.mark_tainted(session_id, name)
                if name not in session_taint:
                    session_taint = sorted({*session_taint, name})

        if r["verdict"] in (PERMIT, APPROVE) and outbound and not policy.get("off"):
            # 1. Transformation-aware structured data-flow firewall (raw, base64, hex, url_encoded,
            #    html_encoded, json_escaped, gzip_base64, zlib_base64, split_chunks, substring, reversed, caesar).
            all_tracked = list(tracked_values or [])
            if session_id and dataflow_firewall is not None:
                all_tracked.extend(dataflow_firewall.get_session_values(session_id))
            flow_hits: list[FlowEvidence] = firewall.check_outbound(name, args_dict, all_tracked, policy=policy)
            if flow_hits:
                sources_str = ", ".join(sorted({ev.source_tool for ev in flow_hits}))
                transforms_str = ", ".join(sorted({ev.transformation for ev in flow_hits}))
                ungrounded_vals = [
                    tv.value
                    for tv in all_tracked
                    if any(
                        ev.source_tool == tv.source_tool and ev.source_field == tv.source_field
                        for ev in flow_hits
                    )
                ]
                if r["verdict"] == PERMIT:
                    r = {
                        "verdict": APPROVE,
                        "ungrounded": ungrounded_vals or [ev.source_field for ev in flow_hits],
                        "flow_evidence": [ev.to_dict() for ev in flow_hits],
                        "reason": (
                            f"'{name}' would send sensitive data read from {sources_str} "
                            f"(transformation: {transforms_str}); data from secret sources needs approval to leave"
                        ),
                    }
                else:
                    r = {**r, "flow_evidence": [ev.to_dict() for ev in flow_hits]}
            # 2. Session-level secret taint: ANY outbound call requires APPROVE regardless of args!
            elif r["verdict"] == PERMIT and session_taint:
                taint_evidence = [
                    FlowEvidence(
                        source_tool=src,
                        source_field="*",
                        intermediate_tools=[],
                        transformation="session_taint",
                        outbound_tool=name,
                        outbound_field="$",
                        sensitivity=Sensitivity.RESTRICTED.name,
                        data_class="session_taint",
                    ).to_dict()
                    for src in session_taint
                ]
                r = {
                    "verdict": APPROVE,
                    "ungrounded": list(session_taint),
                    "flow_evidence": taint_evidence,
                    "reason": (
                        f"Session secret taint active (from {', '.join(session_taint)}): "
                        f"outbound call '{name}' requires approval regardless of argument content"
                    ),
                }

        if r["verdict"] != PERMIT:
            vals = r.get("ungrounded") or [v for v in _values(args_dict) if len(v) > 3]
            return {**r, "tool": name, "arguments": args_dict, "evidence": evidence(vals, untrusted_texts(protocol, body))}
    return None
