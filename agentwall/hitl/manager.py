"""
Human-in-the-loop approvals.

A high-risk call that would otherwise be AUDITed is held (BLOCK) with a token. An admin approves,
denies, or revokes it through /api/hitl. The agent then resends the same call with the header
X-AgentWall-Approval-Token. The token is cryptographically bound to:
  1. `arg_hash` / `fingerprint`: canonical SHA-256 of
     `(agent_id, session_id, tool_name, canonical_json(arguments), policy_sha256, tool_def_sha256)`
  2. Strict `expires_at` TTL expiry (expired, revoked, replayed, policy-changed,
     tool-definition-changed, or argument-tampered tokens ALWAYS fail)
  3. Atomic single-use consumption under an exclusive lock (only 1 concurrent caller can ever win)
  4. Explicit revocation (`revoke(token, reason=...)` / `POST /api/hitl/{token}/revoke`)

Tokens live in Redis when REDIS_URL is set (shared across replicas), otherwise in process memory.
Optional Slack and Telegram webhook notifiers dispatch approval prompts when configured.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from typing import Any

redis: Any = None
try:
    import redis as _redis_pkg

    redis = _redis_pkg
except ImportError:
    pass

TTL = int(os.getenv("AGENTWALL_HITL_TTL", "3600"))

# Capability classes from the verbs and nouns in a tool's name (split on case and separators, so
# sendPayment, send-payment and SEND_PAYMENT agree). Approval is required for the classes in
# AGENTWALL_HITL_CLASSES; AGENTWALL_HITL_TOOLS adds exact tool names.
RISK_WORDS = {
    "financial_transfer": {"pay", "payment", "payments", "transfer", "refund", "charge", "wire", "withdraw",
                           "purchase", "buy", "payout", "invoice"},
    "destructive_write": {"delete", "drop", "truncate", "destroy", "wipe", "purge", "rm", "erase", "format", "kill"},
    "privileged": {"sudo", "root", "chmod", "chown", "privilege", "privileged", "grant", "escalate", "admin"},
    "credential_access": {"credential", "credentials", "secret", "secrets", "password", "passwords", "apikey",
                          "keyring", "vault", "token", "tokens"},
}


def risk_classes(tool_name: str) -> set:
    from agentwall.intent_guard import _name_words
    words = set(_name_words(tool_name))
    return {cls for cls, vocab in RISK_WORDS.items() if words & vocab}
_PREFIX = "hitl:token:"

# Atomic compare-and-delete Lua script for multi-replica Redis deployments.
_REDIS_ATOMIC_CONSUME_LUA = """
local raw = redis.call('GET', KEYS[1])
if not raw then
  return 0
end
if raw == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""


def canonical_json(obj: Any) -> str:
    """Deterministic canonical JSON serialization for cryptographic argument binding."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def arg_binding_hash(
    agent_id: Any,
    tool_name: Any,
    arguments: Any,
    *,
    session_id: Any = "",
    policy_sha256: Any = "",
    tool_def_sha256: Any = "",
) -> str:
    """Canonical SHA-256 binding
    `(agent_id, session_id, tool_name, canonical_json(arguments), policy_sha256, tool_def_sha256)`."""
    payload = canonical_json(
        [
            str(agent_id or ""),
            str(session_id or ""),
            str(tool_name or ""),
            canonical_json(arguments),
            str(policy_sha256 or ""),
            str(tool_def_sha256 or ""),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def fingerprint(
    call: dict[str, Any],
    *,
    policy_sha256: str | None = None,
    tool_def_sha256: str | None = None,
) -> str:
    """Full cryptographic fingerprint of a tool call including policy and tool-definition hashes."""
    pol = call.get("policy_sha256", "") if policy_sha256 is None else policy_sha256
    tdef = call.get("tool_def_sha256", "") if tool_def_sha256 is None else tool_def_sha256
    return arg_binding_hash(
        call.get("agent_id"),
        call.get("tool_name"),
        call.get("arguments"),
        session_id=call.get("session_id"),
        policy_sha256=pol,
        tool_def_sha256=tdef,
    )


class HITLManager:
    _instance: HITLManager | None = None

    @classmethod
    def instance(cls) -> HITLManager:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def __init__(self, notifiers: list[Any] | None = None):
        self.redis_url = os.getenv("REDIS_URL")
        self._r = redis.from_url(self.redis_url, decode_responses=True) if (redis and self.redis_url) else None
        wanted = os.getenv(
            "AGENTWALL_HITL_CLASSES",
            "financial_transfer,destructive_write,privileged,credential_access",
        )
        self.classes = {c.strip() for c in wanted.split(",") if c.strip()}
        self.extra_tools = {t.strip().lower() for t in os.getenv("AGENTWALL_HITL_TOOLS", "").split(",") if t.strip()}
        self.high_risk_tools = ["delete_db", "send_payment", "drop_table", "sudo_command"]
        self._local: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self._notifiers: list[Any] | None = notifiers

    # -- storage -------------------------------------------------------------
    def _is_expired(self, entry: dict[str, Any], now: float | None = None) -> bool:
        t = time.time() if now is None else now
        expires_at = entry.get("expires_at")
        if expires_at is not None and t > float(expires_at):
            return True
        return (t - float(entry.get("ts", 0))) > TTL

    def _get_raw_locked(self, token: str) -> tuple[str | None, dict[str, Any] | None]:
        if self._r:
            raw = self._r.get(_PREFIX + token)
            entry = json.loads(raw) if raw else None
            if entry and self._is_expired(entry):
                self._r.delete(_PREFIX + token)
                return None, None
            return raw, entry
        entry = self._local.get(token)
        if entry and self._is_expired(entry):
            self._local.pop(token, None)
            return None, None
        return None, entry

    def _get(self, token: str) -> dict[str, Any] | None:
        with self._lock:
            _, entry = self._get_raw_locked(token)
            return entry

    def _put_locked(self, token: str, entry: dict[str, Any]) -> None:
        if self._r:
            expires_at = float(entry.get("expires_at", float(entry["ts"]) + TTL))
            ttl = max(1, int(expires_at - time.time()))
            self._r.setex(_PREFIX + token, ttl, json.dumps(entry))
        else:
            self._local[token] = entry

    def _put(self, token: str, entry: dict[str, Any]) -> None:
        with self._lock:
            self._put_locked(token, entry)

    def _delete_locked(self, token: str, expected_raw: str | None = None) -> bool:
        if self._r:
            if expected_raw is not None and hasattr(self._r, "eval"):
                try:
                    return int(self._r.eval(_REDIS_ATOMIC_CONSUME_LUA, 1, _PREFIX + token, expected_raw)) == 1
                except (AttributeError, TypeError):
                    pass
            return self._r.delete(_PREFIX + token) == 1  # only one caller wins the delete
        return self._local.pop(token, None) is not None

    # -- API -----------------------------------------------------------------
    def check_hitl_required(self, call: dict[str, Any]) -> dict[str, Any]:
        classes = risk_classes(str(call.get("tool_name", ""))) & self.classes  # before lower(): sendPayment
        tool_name = str(call.get("tool_name", "")).lower()
        if not classes and tool_name not in self.extra_tools:
            return {"requires_hitl": False}
        reason = f"Tool '{tool_name}' requires human approval ({', '.join(sorted(classes)) or 'listed in AGENTWALL_HITL_TOOLS'})."
        return {"requires_hitl": True, "token": self.request(call, reason), "reason": reason}

    def request(
        self,
        call: dict[str, Any],
        reason: str = "",
        ttl: float | None = None,
        *,
        kind: str = "call",
        policy_sha256: str | None = None,
        tool_def_sha256: str | None = None,
    ) -> str:
        """Hold this exact call (agent, session, tool, arguments, policy hash, tool-def hash)
        for an admin; returns the one-time token.
        kind "tool_definitions" marks changed tool definitions, which approval stores as trusted."""
        token = str(uuid.uuid4())
        now = time.time()
        effective_ttl = float(TTL if ttl is None else ttl)
        expires_at = now + effective_ttl
        pol_sha = str(call.get("policy_sha256") or "") if policy_sha256 is None else str(policy_sha256)
        tdef_sha = str(call.get("tool_def_sha256") or "") if tool_def_sha256 is None else str(tool_def_sha256)
        a_hash = arg_binding_hash(
            call.get("agent_id"),
            call.get("tool_name"),
            call.get("arguments"),
            session_id=call.get("session_id"),
            policy_sha256=pol_sha,
            tool_def_sha256=tdef_sha,
        )
        fp = fingerprint(call, policy_sha256=pol_sha, tool_def_sha256=tdef_sha)
        entry = {
            "token": token,
            "session_id": call.get("session_id"),
            "agent_id": call.get("agent_id"),
            "tool_name": str(call.get("tool_name", "")),
            "arguments": call.get("arguments"),
            "policy_sha256": pol_sha,
            "tool_def_sha256": tdef_sha,
            "arg_hash": a_hash,
            "fingerprint": fp,
            "reason": reason,
            "kind": kind,
            "ts": now,
            "expires_at": expires_at,
            "status": "PENDING",
        }
        with self._lock:
            self._put_locked(token, entry)

        from agentwall.hitl.notifiers import ApprovalNotification, dispatch_approval_notifications

        notif = ApprovalNotification(
            token=token,
            agent_id=str(call.get("agent_id") or "default"),
            session_id=str(call.get("session_id") or "default"),
            tool_name=str(call.get("tool_name") or "unknown"),
            reason=reason or "Approval required",
            arg_hash=a_hash,
            expires_at=expires_at,
            base_url=os.getenv("AGENTWALL_PUBLIC_URL", "http://127.0.0.1:8000"),
        )
        dispatch_approval_notifications(notif, notifiers=self._notifiers)
        return token

    def hold_response(self, token: str, request_sha: str, response: dict[str, Any], approved: Any) -> None:
        """Keep the model response this call came from, so the approval can release that exact
        response. Asking the model again would rarely produce the same arguments."""
        with self._lock:
            _, entry = self._get_raw_locked(token)
            if entry:
                self._put_locked(
                    token,
                    {**entry, "held": {"request": request_sha, "response": response, "approved": sorted(approved)}},
                )

    def approved_tools(self, token: str) -> tuple[Any, Any] | None:
        """(agent_id, definitions) when `token` is an approved tool-definition change, else None."""
        entry = self._get(token) or {}
        if entry.get("kind") == "tool_definitions" and entry.get("status") == "APPROVED":
            return entry["agent_id"], entry["arguments"]
        return None

    def call_sha(self, token: str) -> str | None:
        return (self._get(token) or {}).get("fingerprint")

    def held_response(
        self,
        token: str | None,
        session_id: str,
        agent_id: str,
        request_sha: str,
    ) -> tuple[dict[str, Any], set[int]] | None:
        """(response, indexes of calls approved earlier) for an APPROVED token and the same request, else None."""
        entry = self._get(token) if token else None
        held = (entry or {}).get("held")
        if (
            not held
            or not entry
            or entry.get("status") != "APPROVED"
            or held.get("request") != request_sha
            or (entry.get("session_id"), entry.get("agent_id")) != (session_id, agent_id)
        ):
            return None
        return held["response"], set(held["approved"])

    def pending(self) -> list[dict[str, Any]]:
        with self._lock:
            if self._r:
                entries = [self._get_raw_locked(k[len(_PREFIX):])[1] for k in self._r.scan_iter(_PREFIX + "*")]
            else:
                entries = [self._get_raw_locked(t)[1] for t in list(self._local)]
            return sorted(
                ({k: v for k, v in e.items() if k != "held"} for e in entries if e and e["status"] == "PENDING"),
                key=lambda e: e["ts"],
            )

    def get_entry(self, token: str) -> dict[str, Any] | None:
        """Return a copy of the token record (or None if missing/expired)."""
        with self._lock:
            _, entry = self._get_raw_locked(token)
            return dict(entry) if entry is not None else None

    _DECIDE_LUA = """
    local raw = redis.call('GET', KEYS[1])
    if not raw then return 0 end
    local e = cjson.decode(raw)
    if e['status'] ~= 'PENDING' then return 0 end
    local now = tonumber(ARGV[3])
    if e['expires_at'] and now > tonumber(e['expires_at']) then
      redis.call('DEL', KEYS[1])
      return 0
    end
    e['status'] = ARGV[1]; e['decided_by'] = ARGV[2]; e['decided_at'] = now; e['decision_reason'] = ARGV[4]
    redis.call('SET', KEYS[1], cjson.encode(e), 'KEEPTTL')
    return 1
    """

    def decide(self, token: str, approve: bool, approver: str = "", reason: str = "") -> bool:
        """Move a PENDING approval to exactly one terminal state. Concurrent decisions cannot
        overwrite each other: the first wins, the rest get False."""
        status, now = ("APPROVED" if approve else "DENIED"), time.time()
        if self._r:
            return bool(self._r.eval(self._DECIDE_LUA, 1, _PREFIX + token, status, approver, now, reason))
        with self._lock:
            _, entry = self._get_raw_locked(token)
            if not entry or entry["status"] != "PENDING" or self._is_expired(entry, now=now):
                return False
            entry.update(status=status, decided_by=approver, decided_at=now, decision_reason=reason)
            self._put_locked(token, entry)
            return True

    def revoke(self, token: str, reason: str = "") -> bool:
        """Explicitly revoke a PENDING or APPROVED approval token so it can never be consumed."""
        with self._lock:
            _, entry = self._get_raw_locked(token)
            if not entry or entry["status"] not in ("PENDING", "APPROVED") or self._is_expired(entry):
                return False
            entry["status"] = "REVOKED"
            entry["revoked_at"] = time.time()
            entry["revoke_reason"] = str(reason or "")
            self._put_locked(token, entry)
            return True

    def consume(
        self,
        token: str,
        call: dict[str, Any],
        *,
        policy_sha256: str | None = None,
        tool_def_sha256: str | None = None,
    ) -> bool:
        """Atomically consume an approved non-expired, non-revoked token strictly bound to
        `(agent_id, session_id, tool_name, canonical_json(arguments), policy_sha256, tool_def_sha256)`.

        Under concurrent execution, strictly ONE caller can ever receive True.
        """
        if not token:
            return False
        pol_sha = str(call.get("policy_sha256") or "") if policy_sha256 is None else str(policy_sha256)
        tdef_sha = str(call.get("tool_def_sha256") or "") if tool_def_sha256 is None else str(tool_def_sha256)

        with self._lock:
            raw, entry = self._get_raw_locked(token)
            if not entry or entry.get("status") != "APPROVED" or self._is_expired(entry):
                return False

            # Explicit identity, session, policy-hash, and tool-definition-hash verification.
            if str(entry.get("agent_id") or "") != str(call.get("agent_id") or ""):
                return False
            if str(entry.get("session_id") or "") != str(call.get("session_id") or ""):
                return False
            if not hmac.compare_digest(str(entry.get("policy_sha256") or ""), pol_sha):
                return False
            if not hmac.compare_digest(str(entry.get("tool_def_sha256") or ""), tdef_sha):
                return False

            expected_fp = str(entry.get("fingerprint") or "")
            actual_fp = fingerprint(call, policy_sha256=pol_sha, tool_def_sha256=tdef_sha)
            if not hmac.compare_digest(expected_fp, actual_fp):
                return False

            expected_arg_hash = entry.get("arg_hash")
            if expected_arg_hash:
                actual_arg_hash = arg_binding_hash(
                    call.get("agent_id"),
                    call.get("tool_name"),
                    call.get("arguments"),
                    session_id=call.get("session_id"),
                    policy_sha256=pol_sha,
                    tool_def_sha256=tdef_sha,
                )
                if not hmac.compare_digest(str(expected_arg_hash), actual_arg_hash):
                    return False

            # Atomic single-use removal while holding the exclusive lock.
            return self._delete_locked(token, expected_raw=raw)
