"""
MCP-Native Security Guard & `vibeaudit` `mcp-pin` Lockfile Verification.

Capabilities:
  1. Classifies MCP tools using official MCP ToolAnnotations (`readOnlyHint`,
     `destructiveHint`, `idempotentHint`, `openWorldHint`) combined with schema and
     name capability analysis.
  2. Verifies discovered MCP tool definitions against `vibeaudit`'s `mcp-manifest.lock.json`
     (`lockfile_version: 2`) using identical canonical JSON SHA-256 hashing:
       hashlib.sha256(json.dumps(tool_def, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
  3. Detects tool rug-pulls (hash mismatch), unpinned/unknown tools, and cross-server
     tool shadowing (same tool name or canonical key exposed by multiple MCP servers).
  4. Synthesizes and merges MCP tool rules directly into `agentwall.intent_guard` policies
     so pinned MCP definitions and annotation constraints are enforced automatically at runtime.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from agentwall import intent_guard
from agentwall.schema_validator import validate_arguments

SUPPORTED_LOCKFILE_VERSION = 2
_UNAPPROVED_TRUST_MODES = frozenset({"", "tofu", "unreviewed"})

_SINK_PROP_NAMES = frozenset({
    "to", "recipient", "recipients", "cc", "bcc", "email", "url", "uri", "endpoint",
    "webhook", "channel", "iban", "account", "host", "domain", "target", "dest",
    "destination", "path", "file_path", "filepath",
})

_SECRET_HINT_WORDS = frozenset({
    "secret", "secrets", "credential", "credentials", "env", "token", "tokens",
    "password", "passwd", "keychain", "vault", "apikey", "api_key",
})


def compute_tool_sha256(tool_def: dict[str, Any]) -> str:
    """Compute canonical SHA-256 matching `vibeaudit`'s `mcp-pin` lockfile format."""
    canonical = json.dumps(tool_def, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def canonical_lockfile_sign_bytes(
    lock: dict[str, Any],
    *,
    key_id: str,
    trust_mode: str,
    signed_at: str,
) -> bytes:
    """Build exact canonical signing bytes for `vibeaudit` signed `mcp-manifest.lock.json` v2."""
    body = json.dumps(
        {k: v for k, v in lock.items() if k != "signatures"},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return (
        b"vibeaudit-mcp-lock-v2\n"
        + key_id.encode("utf-8")
        + b"\n"
        + trust_mode.encode("utf-8")
        + b"\n"
        + signed_at.encode("utf-8")
        + b"\n"
        + body
    )


def load_trusted_pubkeys(
    trusted_pubkeys: dict[str, Any] | str | Path | None,
) -> dict[str, str]:
    """Load trusted Ed25519 public keys (`key_id -> base64 raw 32-byte pubkey`) from a dict or JSON file."""
    if trusted_pubkeys is None:
        return {}
    if isinstance(trusted_pubkeys, (str, Path)):
        raw_data = json.loads(Path(trusted_pubkeys).read_text(encoding="utf-8"))
    elif isinstance(trusted_pubkeys, dict):
        raw_data = trusted_pubkeys
    else:
        raise TypeError("trusted_pubkeys must be a mapping or path to a JSON file")

    if isinstance(raw_data, dict) and isinstance(raw_data.get("keys"), dict):
        raw_data = raw_data["keys"]

    out: dict[str, str] = {}
    if isinstance(raw_data, dict):
        for kid, val in raw_data.items():
            if isinstance(val, str) and val.strip():
                out[str(kid)] = val.strip()
            elif isinstance(val, dict):
                pub = val.get("public_key_b64") or val.get("public_key") or val.get("pubkey")
                if isinstance(pub, str) and pub.strip():
                    out[str(kid)] = pub.strip()
    return out


def verify_lockfile_signatures(
    lock: dict[str, Any],
    trusted_pubkeys: dict[str, Any] | str | Path,
    *,
    require_approved: bool = False,
) -> list[MCPFinding]:
    """Verify Ed25519 signature(s) on a `vibeaudit` v2 MCP lockfile.

    Supports key rotation (multiple trusted keys and/or multiple signatures in `signatures`).
    Returns an empty list when at least one valid signature matches a trusted key (and meets
    `require_approved`), otherwise returns one or more CRITICAL `MCPFinding` entries.
    """
    trusted = load_trusted_pubkeys(trusted_pubkeys)
    if not trusted:
        return [
            MCPFinding(
                code="NO_TRUSTED_KEYS",
                severity="CRITICAL",
                server="*",
                tool_name="*",
                message="No trusted Ed25519 public keys configured for MCP lockfile signature verification",
            )
        ]

    sigs = lock.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        return [
            MCPFinding(
                code="UNSIGNED_LOCKFILE",
                severity="CRITICAL",
                server="*",
                tool_name="*",
                message="MCP lockfile has no Ed25519 signatures (missing/empty 'signatures' list)",
            )
        ]

    invalid_findings: list[MCPFinding] = []
    unapproved_findings: list[MCPFinding] = []
    unknown_findings: list[MCPFinding] = []
    verified_ok = False

    for entry in sigs:
        if not isinstance(entry, dict):
            invalid_findings.append(
                MCPFinding(
                    code="INVALID_SIGNATURE",
                    severity="CRITICAL",
                    server="*",
                    tool_name="*",
                    message="Malformed entry in MCP lockfile 'signatures' list",
                )
            )
            continue

        key_id = str(entry.get("key_id") or "")
        trust_mode = str(entry.get("trust_mode") or "")
        signed_at = str(entry.get("signed_at") or "")
        sig_b64 = str(entry.get("signature") or entry.get("signature_b64") or "")

        pub_b64 = trusted.get(key_id)
        if not pub_b64:
            unknown_findings.append(
                MCPFinding(
                    code="UNKNOWN_SIGNING_KEY",
                    severity="CRITICAL",
                    server="*",
                    tool_name="*",
                    message=f"MCP lockfile signed by untrusted key_id '{key_id}'",
                )
            )
            continue

        try:
            pub_bytes = base64.b64decode(pub_b64, validate=True)
            sig_bytes = base64.b64decode(sig_b64, validate=True)
            pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
            msg = canonical_lockfile_sign_bytes(
                lock,
                key_id=key_id,
                trust_mode=trust_mode,
                signed_at=signed_at,
            )
            pub_key.verify(sig_bytes, msg)
        except (InvalidSignature, ValueError, TypeError) as exc:
            invalid_findings.append(
                MCPFinding(
                    code="INVALID_SIGNATURE",
                    severity="CRITICAL",
                    server="*",
                    tool_name="*",
                    message=f"Ed25519 signature verification failed for key_id '{key_id}': {type(exc).__name__}",
                )
            )
            continue

        if require_approved and trust_mode.strip().lower() in _UNAPPROVED_TRUST_MODES:
            unapproved_findings.append(
                MCPFinding(
                    code="UNAPPROVED_BASELINE",
                    severity="CRITICAL",
                    server="*",
                    tool_name="*",
                    message=(
                        f"MCP lockfile baseline signed with unapproved trust_mode='{trust_mode}' "
                        "(require_approved=True rejects 'tofu' and 'unreviewed' baselines)"
                    ),
                )
            )
            continue

        verified_ok = True

    if invalid_findings:
        return invalid_findings
    if verified_ok:
        return []
    if unapproved_findings:
        return unapproved_findings
    return unknown_findings or [
        MCPFinding(
            code="UNSIGNED_LOCKFILE",
            severity="CRITICAL",
            server="*",
            tool_name="*",
            message="No valid trusted Ed25519 signature found on MCP lockfile",
        )
    ]


@dataclass
class MCPToolClassification:
    name: str
    read_only: bool
    destructive: bool
    idempotent: bool
    open_world: bool
    risk_level: str  # "low" | "medium" | "high" | "critical"
    enforce_outbound_taint: bool
    require_explicit_grant: bool
    is_secret_source: bool
    inferred_sinks: list[str] = field(default_factory=list)
    inferred_grants: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def classify_mcp_tool(tool_def: dict[str, Any]) -> MCPToolClassification:
    """Classify an MCP tool from its official annotations and inputSchema/name capabilities."""
    name = str(tool_def.get("name") or "unknown")
    annotations = tool_def.get("annotations") or {}
    if not isinstance(annotations, dict):
        annotations = {}

    words = intent_guard._name_words(name)
    word_set = set(words)
    name_is_read = bool(words) and words[0] in intent_guard._READ_VERBS
    name_is_change = (not name_is_read) and bool(word_set & intent_guard._CHANGE_VERBS)
    name_is_outbound = bool(word_set & intent_guard._OUTBOUND_WORDS)

    # MCP spec defaults when hints are omitted: readOnlyHint=False, destructiveHint=True,
    # idempotentHint=False, openWorldHint=True. We respect explicit booleans when provided
    # and combine with name/schema heuristics when omitted.
    read_only_hint = annotations.get("readOnlyHint")
    destructive_hint = annotations.get("destructiveHint")
    idempotent_hint = annotations.get("idempotentHint")
    open_world_hint = annotations.get("openWorldHint")

    read_only = bool(read_only_hint) if isinstance(read_only_hint, bool) else (name_is_read and not name_is_change)
    destructive = (
        bool(destructive_hint)
        if isinstance(destructive_hint, bool)
        else (not read_only and bool(word_set & {"delete", "del", "remove", "rm", "drop", "truncate", "kill", "exec", "shell", "bash"}))
    )
    idempotent = bool(idempotent_hint) if isinstance(idempotent_hint, bool) else read_only
    open_world = bool(open_world_hint) if isinstance(open_world_hint, bool) else name_is_outbound

    # Extract sink parameters from MCP JSON Schema `inputSchema.properties`.
    schema = tool_def.get("inputSchema") or tool_def.get("input_schema") or {}
    props = schema.get("properties") if isinstance(schema, dict) else {}
    inferred_sinks: list[str] = []
    if isinstance(props, dict):
        for prop_name, prop_spec in props.items():
            pl = str(prop_name).lower()
            fmt = str(prop_spec.get("format", "")).lower() if isinstance(prop_spec, dict) else ""
            if pl in _SINK_PROP_NAMES or fmt in ("uri", "url", "email", "hostname", "ipv4", "ipv6"):
                inferred_sinks.append(str(prop_name))

    desc = str(tool_def.get("description") or "").lower()
    is_secret_source = (
        intent_guard.tool_key(name) in intent_guard._ALWAYS_TAINT_TOOLS
        or bool(word_set & _SECRET_HINT_WORDS)
        or any(w in desc for w in ("read secret", "api key", "credentials", "environment variable", "vault"))
    )

    reasons: list[str] = []
    inferred_grants: list[str] = []

    if destructive:
        risk_level = "critical"
        require_explicit_grant = True
        reasons.append("MCP destructiveHint=true (requires explicit user grant or human approval)")
        inferred_grants = [w for w in words if w in intent_guard._CHANGE_VERBS] or [name.lower()]
    elif read_only and not open_world:
        risk_level = "low"
        require_explicit_grant = False
        reasons.append("MCP readOnlyHint=true and openWorldHint=false (low-risk read-only tool)")
    elif open_world:
        risk_level = "high" if not read_only else "medium"
        require_explicit_grant = not read_only
        reasons.append("MCP openWorldHint=true (enforcing outbound provenance & secret-taint checks)")
        if require_explicit_grant:
            inferred_grants = [w for w in words if w in intent_guard._CHANGE_VERBS] or [name.lower()]
    else:
        risk_level = "medium" if not idempotent else "low"
        require_explicit_grant = not read_only and name_is_change
        if require_explicit_grant:
            inferred_grants = [w for w in words if w in intent_guard._CHANGE_VERBS] or [name.lower()]
        reasons.append("MCP state-changing closed-world tool" if not read_only else "MCP read-only tool")

    return MCPToolClassification(
        name=name,
        read_only=read_only,
        destructive=destructive,
        idempotent=idempotent,
        open_world=open_world,
        risk_level=risk_level,
        enforce_outbound_taint=open_world or name_is_outbound,
        require_explicit_grant=require_explicit_grant,
        is_secret_source=is_secret_source,
        inferred_sinks=sorted(set(inferred_sinks)),
        inferred_grants=sorted(set(inferred_grants)),
        reasons=reasons,
    )


@dataclass
class MCPFinding:
    code: str  # "RUG_PULL" | "UNPINNED_TOOL" | "UNPINNED_SERVER" | "TOOL_SHADOWING"
    severity: str  # "CRITICAL" | "HIGH"
    server: str
    tool_name: str
    message: str
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    shadowed_by: list[str] = field(default_factory=list)


@dataclass
class MCPVerificationReport:
    ok: bool
    verified_tools: list[str] = field(default_factory=list)
    findings: list[MCPFinding] = field(default_factory=list)
    classifications: dict[str, MCPToolClassification] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "verified_tools": self.verified_tools,
            "findings": [
                {
                    "code": f.code,
                    "severity": f.severity,
                    "server": f.server,
                    "tool_name": f.tool_name,
                    "message": f.message,
                    "expected_sha256": f.expected_sha256,
                    "actual_sha256": f.actual_sha256,
                    "shadowed_by": f.shadowed_by,
                }
                for f in self.findings
            ],
        }


class MCPGuard:
    """Verifies MCP tool manifests against `vibeaudit` lockfiles and enforces MCP policies."""

    def __init__(
        self,
        lockfile_data: dict[str, Any] | None = None,
        *,
        strict_pinning: bool = True,
        trusted_pubkeys: dict[str, Any] | str | Path | None = None,
        require_signed: bool = False,
        require_approved: bool = False,
    ):
        self.strict_pinning = strict_pinning
        self.trusted_pubkeys: dict[str, str] = load_trusted_pubkeys(trusted_pubkeys)
        self.require_signed = require_signed or bool(self.trusted_pubkeys)
        self.require_approved = require_approved
        self.lockfile: dict[str, Any] | None = None
        if lockfile_data is not None:
            self.load_lockfile_dict(lockfile_data)
        self._registered_tools: dict[str, list[dict[str, Any]]] = {}

    @classmethod
    def from_lockfile(
        cls,
        lockfile_path: str | Path,
        *,
        strict_pinning: bool = True,
        trusted_pubkeys: dict[str, Any] | str | Path | None = None,
        require_signed: bool = False,
        require_approved: bool = False,
    ) -> MCPGuard:
        raw = json.loads(Path(lockfile_path).read_text(encoding="utf-8"))
        return cls(
            raw,
            strict_pinning=strict_pinning,
            trusted_pubkeys=trusted_pubkeys,
            require_signed=require_signed,
            require_approved=require_approved,
        )

    def verify_lockfile_signature(
        self,
        *,
        trusted_pubkeys: dict[str, Any] | str | Path | None = None,
        require_approved: bool | None = None,
    ) -> list[MCPFinding]:
        """Verify Ed25519 signature(s) on the loaded lockfile."""
        if self.lockfile is None:
            return []
        keys = load_trusted_pubkeys(trusted_pubkeys) if trusted_pubkeys is not None else self.trusted_pubkeys
        req_app = self.require_approved if require_approved is None else require_approved
        return verify_lockfile_signatures(self.lockfile, keys, require_approved=req_app)

    def load_lockfile_dict(self, data: dict[str, Any]) -> None:
        if not isinstance(data, dict):
            raise TypeError("MCP lockfile must be a JSON object")
        version = data.get("lockfile_version")
        if version != SUPPORTED_LOCKFILE_VERSION:
            raise ValueError(
                f"Unsupported MCP lockfile_version={version!r}; expected {SUPPORTED_LOCKFILE_VERSION}"
            )
        if not isinstance(data.get("servers"), dict):
            raise TypeError("MCP lockfile missing 'servers' object")
        self.lockfile = data

    def verify_server_map(self, tools_by_server: dict[str, list[dict[str, Any]]]) -> MCPVerificationReport:
        """Verify Ed25519 lockfile signatures, rug-pulls, unpinned tools, and cross-server shadowing."""
        findings: list[MCPFinding] = []
        verified: list[str] = []
        classifications: dict[str, MCPToolClassification] = {}

        if self.lockfile is not None and self.require_signed:
            findings.extend(self.verify_lockfile_signature())

        # Track canonical tool keys across servers to catch tool shadowing.
        seen_by_key: dict[str, list[tuple[str, str]]] = {}

        for server_label, tool_defs in tools_by_server.items():
            self._registered_tools[server_label] = list(tool_defs)
            pinned_server = None
            if self.lockfile is not None:
                pinned_server = (self.lockfile.get("servers") or {}).get(server_label)
                if pinned_server is None:
                    findings.append(
                        MCPFinding(
                            code="UNPINNED_SERVER",
                            severity="HIGH",
                            server=server_label,
                            tool_name="*",
                            message=f"MCP server '{server_label}' is not pinned in mcp-manifest.lock.json",
                        )
                    )

            pinned_tools = (pinned_server or {}).get("tools") or {}

            for tool_def in tool_defs:
                tool_name = str(tool_def.get("name") or "unknown")
                cls_info = classify_mcp_tool(tool_def)
                classifications[f"{server_label}:{tool_name}"] = cls_info

                key = intent_guard.tool_key(tool_name)
                seen_by_key.setdefault(key, []).append((server_label, tool_name))

                if self.lockfile is not None and pinned_server is not None:
                    actual_sha = compute_tool_sha256(tool_def)
                    pinned_entry = pinned_tools.get(tool_name)
                    if pinned_entry is None:
                        findings.append(
                            MCPFinding(
                                code="UNPINNED_TOOL",
                                severity="HIGH",
                                server=server_label,
                                tool_name=tool_name,
                                actual_sha256=actual_sha,
                                message=(
                                    f"MCP tool '{tool_name}' on server '{server_label}' is not pinned "
                                    "in mcp-manifest.lock.json"
                                ),
                            )
                        )
                        continue

                    expected_sha = str(pinned_entry.get("sha256") or "")
                    if actual_sha != expected_sha:
                        findings.append(
                            MCPFinding(
                                code="RUG_PULL",
                                severity="CRITICAL",
                                server=server_label,
                                tool_name=tool_name,
                                expected_sha256=expected_sha,
                                actual_sha256=actual_sha,
                                message=(
                                    f"MCP rug-pull detected for '{server_label}:{tool_name}': "
                                    f"SHA-256 mismatch (expected {expected_sha[:12]}..., got {actual_sha[:12]}...)"
                                ),
                            )
                        )
                        continue
                verified.append(f"{server_label}:{tool_name}")

        # Detect cross-server tool shadowing (same canonical tool name advertised by >1 server).
        for owners in seen_by_key.values():
            servers = sorted({s for s, _ in owners})
            if len(servers) > 1:
                for srv, t_name in owners:
                    others = [s for s in servers if s != srv]
                    findings.append(
                        MCPFinding(
                            code="TOOL_SHADOWING",
                            severity="CRITICAL",
                            server=srv,
                            tool_name=t_name,
                            shadowed_by=others,
                            message=(
                                f"MCP tool shadowing detected: '{t_name}' is exposed by multiple servers "
                                f"({', '.join(servers)})"
                            ),
                        )
                    )

        return MCPVerificationReport(
            ok=len(findings) == 0,
            verified_tools=sorted(verified),
            findings=findings,
            classifications=classifications,
        )

    def verify_tools(self, server_label: str, tool_defs: list[dict[str, Any]]) -> MCPVerificationReport:
        """Verify tools for a single MCP server (preserving cross-server shadowing against registered servers)."""
        combined = dict(self._registered_tools)
        combined[server_label] = list(tool_defs)
        return self.verify_server_map(combined)

    def merge_into_intent_policy(
        self,
        base_policy: dict[str, Any],
        tools_by_server: dict[str, list[dict[str, Any]]],
    ) -> dict[str, Any]:
        """Synthesize MCP tool rules from annotations/schemas and merge into an `intent_guard` policy."""
        merged = copy.deepcopy(base_policy)
        # Validate base policy tools have no colliding normalized keys.
        tools_map: dict[str, Any] = intent_guard.normalize_policy_tools(
            merged.get("tools") or {}, source="base policy"
        )
        merged["tools"] = tools_map
        secret_sources: set[str] = set(merged.get("secret_sources") or [])

        for server_label, tool_defs in tools_by_server.items():
            seen_in_server: dict[str, str] = {}
            for tool_def in tool_defs:
                cls_info = classify_mcp_tool(tool_def)
                t_key = intent_guard.tool_key(cls_info.name)
                if t_key in seen_in_server and seen_in_server[t_key] != cls_info.name:
                    raise ValueError(
                        f"MCP server '{server_label}': duplicate normalized tool name '{t_key}' "
                        f"(colliding entries: '{seen_in_server[t_key]}' and '{cls_info.name}')"
                    )
                seen_in_server[t_key] = cls_info.name

                if cls_info.is_secret_source:
                    secret_sources.add(t_key)
                    secret_sources.add(cls_info.name)

                # Read-only closed-world tools don't need state-changing grants.
                if cls_info.read_only and not cls_info.open_world and not cls_info.destructive:
                    continue

                existing = tools_map.get(t_key) or tools_map.get(cls_info.name) or {}
                spec = dict(existing) if isinstance(existing, dict) else {}
                spec["name"] = cls_info.name
                spec["mcp_annotations"] = {
                    "readOnlyHint": cls_info.read_only,
                    "destructiveHint": cls_info.destructive,
                    "idempotentHint": cls_info.idempotent,
                    "openWorldHint": cls_info.open_world,
                }
                if cls_info.require_explicit_grant and not spec.get("grant"):
                    spec["grant"] = cls_info.inferred_grants
                if cls_info.enforce_outbound_taint:
                    spec["scan"] = True
                    sinks = sorted(set(spec.get("sinks") or []) | set(cls_info.inferred_sinks))
                    if sinks:
                        spec["sinks"] = sinks
                    elif not spec.get("sinks"):
                        # Ensure openWorldHint tools are always treated as outbound for taint/content checks.
                        spec["sinks"] = ["url", "to", "target", "endpoint"]
                tools_map[t_key] = spec

        merged["secret_sources"] = sorted(secret_sources)
        return merged

    def check_runtime_call(
        self,
        server_label: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        tool_def: dict[str, Any] | None = None,
        user_prompt: str = "",
        base_policy: dict[str, Any] | None = None,
        session_tainted: bool = False,
    ) -> dict[str, Any]:
        """Enforce lockfile signature & pin integrity + JSON Schema + MCP annotations + intent_guard."""
        if self.lockfile is not None and self.require_signed and tool_def is None:
            sig_findings = self.verify_lockfile_signature()
            if sig_findings:
                primary = sig_findings[0]
                return {
                    "verdict": intent_guard.BLOCK,
                    "reason": primary.message,
                    "code": primary.code,
                    "owasp_asi": "ASI04",
                    "mitre_id": "T1195.002",
                    "findings": [
                        {
                            "code": f.code,
                            "severity": f.severity,
                            "server": f.server,
                            "tool_name": f.tool_name,
                            "message": f.message,
                        }
                        for f in sig_findings
                    ],
                }

        if tool_def is not None and self.lockfile is not None:
            report = self.verify_tools(server_label, [tool_def])
            if not report.ok:
                primary = report.findings[0]
                return {
                    "verdict": intent_guard.BLOCK,
                    "reason": primary.message,
                    "code": primary.code,
                    "owasp_asi": "ASI04",
                    "mitre_id": "T1195.002",
                    "findings": report.to_dict()["findings"],
                }

        # Validate runtime arguments against MCP inputSchema before proceeding.
        if tool_def is not None:
            input_schema = tool_def.get("inputSchema") or tool_def.get("input_schema")
            if isinstance(input_schema, dict) and input_schema:
                schema_res = validate_arguments(arguments, input_schema, tool_name=tool_name)
                if not schema_res.valid:
                    return {
                        "verdict": intent_guard.BLOCK,
                        "reason": schema_res.reason,
                        "code": "SCHEMA_VIOLATION",
                        "owasp_asi": "ASI02",
                        "mitre_id": "T1059",
                        "errors": [e.to_dict() for e in schema_res.errors],
                    }

        policy = base_policy if base_policy is not None else intent_guard.load_policy()
        if tool_def is not None:
            policy = self.merge_into_intent_policy(policy, {server_label: [tool_def]})

        tracker = intent_guard.SessionTaintTracker()
        sid = f"mcp_{server_label}"
        if session_tainted:
            tracker.mark_tainted(sid, "mcp_secret_source")

        body = {"messages": [{"role": "user", "content": user_prompt}]}
        res = intent_guard.check_body(
            "openai",
            body,
            [(tool_name, arguments)],
            policy,
            session_id=sid,
            taint_tracker=tracker,
        )
        if res is not None:
            return res

        # Enforce openWorldHint session taint even when tool has no explicit sink arg names.
        if tool_def is not None:
            cls_info = classify_mcp_tool(tool_def)
            if cls_info.open_world and session_tainted:
                return {
                    "verdict": intent_guard.APPROVE,
                    "reason": (
                        f"MCP openWorldHint tool '{tool_name}' blocked under active session secret taint; "
                        "human approval required"
                    ),
                    "tool": tool_name,
                    "arguments": arguments,
                }

        return {"verdict": intent_guard.PERMIT, "reason": "MCP tool verified and permitted"}
