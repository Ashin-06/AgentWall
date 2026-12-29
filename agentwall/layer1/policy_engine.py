"""
Semantic Policy Engine v2.

Improvements over v1:
  1. Compiled AST - rules parsed once at load, not re-evaluated each time
  2. Policy variants - load 'strict', 'standard', 'permissive' profiles
  3. Conflict detection integration - raises on load if conflicts found
  4. Per-agent policy scoping
  5. Wildcard tool glob patterns
  6. Built-in per-tool path scopes & shell command risk class guardrails
"""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path

import yaml

from agentwall.layer1.conflict_detector import ConflictDetector
from agentwall.layer1.scopes import BLOCK as SCOPE_BLOCK
from agentwall.layer1.scopes import check_path_scope, check_shell_risk

DEFAULT_POLICY_PATH = Path(__file__).parent.parent.parent / "config" / "policy.yaml"

PROFILES = {
    "strict":      {"default_action": "BLOCK",  "promote_audit": True},
    "standard":    {"default_action": "PERMIT",  "promote_audit": False},
    "permissive":  {"default_action": "PERMIT",  "promote_audit": False},
}


class CompiledRule:
    __slots__ = ("action", "agent_glob", "conditions", "mitre_id", "name", "reason", "tool_glob")

    def __init__(self, raw: dict):
        self.name       = raw.get("name", "unnamed")
        self.tool_glob  = raw.get("tool", "*")
        self.agent_glob = raw.get("agent", "*")
        self.conditions = {k: dict(v) for k, v in (raw.get("match") or {}).items()}
        self.action     = raw.get("action", "BLOCK")
        self.reason     = raw.get("reason", self.name)
        self.mitre_id   = raw.get("mitre_id")

        # Pre-compile regex for performance
        for conds in self.conditions.values():
            if "regex" in conds:
                conds["_compiled_re"] = re.compile(conds["regex"], re.IGNORECASE)

    def matches(self, call: dict) -> bool:
        # fnmatch() is case-insensitive only on Windows; compare lowercased everywhere.
        if not fnmatch.fnmatchcase(str(call["tool_name"]).lower(), self.tool_glob.lower()):
            return False
        if not fnmatch.fnmatchcase(str(call["agent_id"]).lower(), self.agent_glob.lower()):
            return False
        args = call.get("arguments", {})
        for key, conds in self.conditions.items():
            if key in ("", "*"):
                # Match against all argument values combined
                val = " ".join(str(v) for v in args.values())
                if call.get("context"):
                    val += " " + str(call["context"])
            else:
                val = str(args.get(key, ""))

            # P2 Fix: Case-insensitive matching for 'contains' and custom rules
            val = val.lower()

            if not self._eval(val, conds):
                return False
        return True

    def _eval(self, value: str, conds: dict) -> bool:
        if "contains" in conds:
            patterns = conds["contains"] if isinstance(conds["contains"], list) else [conds["contains"]]
            if not any(str(p).lower() in value for p in patterns):
                return False
        if "_compiled_re" in conds:
            if not conds["_compiled_re"].search(value):
                return False
        elif "regex" in conds and not re.search(conds["regex"], value, re.IGNORECASE):
            return False
        if "starts_with" in conds and not value.startswith(str(conds["starts_with"]).lower()):
            return False
        if "not_in_allowlist" in conds and value in [str(v).lower() for v in conds["not_in_allowlist"]]:
            return False
        return not ("max_length" in conds and len(value) <= int(conds["max_length"]))


class PolicyEngine:
    def __init__(self, policy_path: str | None = None, policy_variant: str = "standard"):
        self._path = policy_path or os.getenv("AGENTWALL_POLICY") or str(DEFAULT_POLICY_PATH)
        self._variant = policy_variant
        self._profile = PROFILES.get(policy_variant, PROFILES["standard"])
        self._allowed_roots: list[str] | None = None
        self._rules   = self._load_and_compile(self._path)
        if self._profile["promote_audit"]:
            print("[PolicyEngine] [STRICT] Strict Mode active - all AUDIT rules promoted to BLOCK")

    def _load_and_compile(self, path: str) -> list[CompiledRule]:
        p = Path(path)
        if not p.exists():
            return []
        with open(p, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        raw_rules = [dict(r) for r in (data.get("rules") or [])]
        roots = data.get("allowed_roots")
        self._allowed_roots = list(roots) if isinstance(roots, list) else None

        # In strict mode, promote every AUDIT rule to BLOCK
        if self._profile.get("promote_audit"):
            for r in raw_rules:
                if r.get("action") == "AUDIT":
                    r["action"] = "BLOCK"
                    r["reason"] = f"[Strict] {r.get('reason', r.get('name', ''))}"

        # Validate for conflicts
        # SURFACING CONFLICTS (M-2 Fix)
        issues = ConflictDetector().check(raw_rules)
        if issues:
            print(f"[PolicyEngine] [WARNING] Detected {len(issues)} policy conflicts:")
            for issue in issues:
                print(f"  - {issue}")
            if os.getenv("AGENTWALL_STRICT_POLICY") == "1":
                raise ValueError("Policy conflict detected in strict mode")

        return [CompiledRule(r) for r in raw_rules]

    def check(self, call: dict) -> dict:
        tool_name = str(call.get("tool_name", ""))
        args = call.get("arguments", {})

        for rule in self._rules:
            if rule.matches(call):
                res = {
                    "action":   rule.action,
                    "reason":   rule.reason,
                    "rule":     rule.name,
                    "mitre_id": rule.mitre_id,
                }
                # Additional enforcement for strict mode promotion
                if self._profile.get("promote_audit") and res["action"] == "AUDIT":
                    res["action"] = "BLOCK"
                    res["reason"] = f"[Strict Mode Audit Promotion] {res['reason']}"
                if res["action"] == "BLOCK":
                    return res
                # Even if a rule returned PERMIT or AUDIT, enforce hard path/shell guardrails.
                guard = self._check_hard_scopes(tool_name, args)
                if guard is not None:
                    return guard
                return res

        guard = self._check_hard_scopes(tool_name, args)
        if guard is not None:
            return guard

        return {
            "action": self._profile["default_action"],
            "reason": "No matching rule - default action applied",
            "rule":   None,
        }

    def _check_hard_scopes(self, tool_name: str, args: dict) -> dict | None:
        """Built-in Layer 1 guardrails for file-write path scopes and risky shell commands."""
        path_violation = check_path_scope(tool_name, args, allowed_roots=self._allowed_roots)
        if path_violation:
            return {
                "action": "BLOCK",
                "reason": path_violation["reason"],
                "rule": f"path_scope:{path_violation['category']}",
                "mitre_id": "T1546" if path_violation["category"] == "sensitive_path" else "T1083",
            }
        shell_risk = check_shell_risk(tool_name, args)
        if shell_risk:
            action = "BLOCK" if (shell_risk["verdict"] == SCOPE_BLOCK or self._variant != "permissive") else "AUDIT"
            return {
                "action": action,
                "reason": shell_risk["reason"],
                "rule": f"shell_risk:{shell_risk['risk_class']}",
                "mitre_id": "T1059.004",
            }
        return None

    def reload(self):
        self._rules = self._load_and_compile(self._path)

    def get_essential_tools(self) -> list[str]:
        """Returns a list of tools that are always permitted, even in lockdown."""
        default = "get_weather,read_docs,search,get_status,check_health"
        val = os.getenv("AGENTWALL_ESSENTIAL_TOOLS", default)
        return [t.strip() for t in val.split(",")]
