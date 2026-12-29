"""
Human-in-the-loop approvals.

A high-risk call that would otherwise be AUDITed is held (BLOCK) with a token. An admin approves or
denies it through /api/hitl. The agent then resends the same call with the header
X-AgentWall-Approval-Token. The token is bound to a fingerprint of that exact call (session, agent,
tool, arguments) and is consumed on use.

Tokens live in Redis when REDIS_URL is set (shared across replicas), otherwise in process memory.
"""
import hashlib
import json
import os
import threading
import time
import uuid

try:
    import redis
except ImportError:
    redis = None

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


def fingerprint(call: dict) -> str:
    body = json.dumps([call.get("session_id"), call.get("agent_id"), call.get("tool_name"),
                       call.get("arguments")], sort_keys=True, default=str)
    return hashlib.sha256(body.encode()).hexdigest()


class HITLManager:
    _instance = None

    @classmethod
    def instance(cls):
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def __init__(self):
        self.redis_url = os.getenv("REDIS_URL")
        self._r = redis.from_url(self.redis_url, decode_responses=True) if (redis and self.redis_url) else None
        wanted = os.getenv("AGENTWALL_HITL_CLASSES", "financial_transfer,destructive_write,privileged,credential_access")
        self.classes = {c.strip() for c in wanted.split(",") if c.strip()}
        self.extra_tools = {t.strip().lower() for t in os.getenv("AGENTWALL_HITL_TOOLS", "").split(",") if t.strip()}
        self._local = {}
        self._lock = threading.Lock()

    # -- storage -------------------------------------------------------------
    def _get(self, token):
        if self._r:
            raw = self._r.get(_PREFIX + token)
            return json.loads(raw) if raw else None
        entry = self._local.get(token)
        if entry and time.time() - entry["ts"] > TTL:
            self._local.pop(token, None)
            return None
        return entry

    def _put(self, token, entry):
        if self._r:
            ttl = max(1, int(TTL - (time.time() - entry["ts"])))
            self._r.setex(_PREFIX + token, ttl, json.dumps(entry))
        else:
            self._local[token] = entry

    def _delete(self, token) -> bool:
        if self._r:
            return self._r.delete(_PREFIX + token) == 1  # only one caller wins the delete
        return self._local.pop(token, None) is not None

    # -- API -----------------------------------------------------------------
    def check_hitl_required(self, call: dict) -> dict:
        classes = risk_classes(str(call.get("tool_name", ""))) & self.classes  # before lower(): sendPayment
        tool_name = str(call.get("tool_name", "")).lower()
        if not classes and tool_name not in self.extra_tools:
            return {"requires_hitl": False}
        reason = f"Tool '{tool_name}' requires human approval ({', '.join(sorted(classes)) or 'listed in AGENTWALL_HITL_TOOLS'})."
        return {"requires_hitl": True, "token": self.request(call, reason), "reason": reason}

    def request(self, call: dict, reason: str = "", kind: str = "call") -> str:
        """Hold this exact call (session, agent, tool, arguments) for an admin; returns the one-time token.
        kind "tool_definitions" marks changed tool definitions, which approval stores as trusted."""
        token = str(uuid.uuid4())
        self._put(token, {
            "token": token, "session_id": call.get("session_id"), "agent_id": call.get("agent_id"),
            "tool_name": str(call.get("tool_name", "")), "arguments": call.get("arguments"),
            "fingerprint": fingerprint(call), "reason": reason, "kind": kind, "ts": time.time(), "status": "PENDING",
        })
        return token

    def hold_response(self, token: str, request_sha: str, response: dict, approved) -> None:
        """Keep the model response this call came from, so the approval can release that exact
        response. Asking the model again would rarely produce the same arguments."""
        entry = self._get(token)
        if entry:
            self._put(token, {**entry, "held": {"request": request_sha, "response": response, "approved": sorted(approved)}})

    def approved_tools(self, token: str):
        """(agent_id, definitions) when `token` is an approved tool-definition change, else None."""
        entry = self._get(token) or {}
        if entry.get("kind") == "tool_definitions" and entry["status"] == "APPROVED":
            return entry["agent_id"], entry["arguments"]

    def call_sha(self, token: str):
        return (self._get(token) or {}).get("fingerprint")

    def held_response(self, token: str, session_id: str, agent_id: str, request_sha: str):
        """(response, indexes of calls approved earlier) for an APPROVED token and the same request, else None."""
        entry = self._get(token) if token else None
        held = (entry or {}).get("held")
        if (not held or entry["status"] != "APPROVED" or held["request"] != request_sha
                or (entry["session_id"], entry["agent_id"]) != (session_id, agent_id)):
            return None
        return held["response"], set(held["approved"])

    def pending(self) -> list:
        if self._r:
            entries = [self._get(k[len(_PREFIX):]) for k in self._r.scan_iter(_PREFIX + "*")]
        else:
            entries = [self._get(t) for t in list(self._local)]
        return sorted(({k: v for k, v in e.items() if k != "held"} for e in entries if e and e["status"] == "PENDING"),
                      key=lambda e: e["ts"])

    _DECIDE_LUA = """
    local raw = redis.call('GET', KEYS[1])
    if not raw then return 0 end
    local e = cjson.decode(raw)
    if e['status'] ~= 'PENDING' then return 0 end
    e['status'] = ARGV[1]; e['decided_by'] = ARGV[2]; e['decided_at'] = tonumber(ARGV[3]); e['decision_reason'] = ARGV[4]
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
            entry = self._get(token)
            if not entry or entry["status"] != "PENDING":
                return False
            entry.update(status=status, decided_by=approver, decided_at=now, decision_reason=reason)
            self._put(token, entry)
            return True

    def consume(self, token: str, call: dict) -> bool:
        """True once, for an approved token whose fingerprint matches this exact call."""
        entry = self._get(token)
        if not entry or entry["status"] != "APPROVED" or entry["fingerprint"] != fingerprint(call):
            return False
        return self._delete(token)
