"""
Role-Based Access Control for AI agents.

Treat agents like employees:
  - Each agent_id has a "role"
  - Each role has an allowlist of tools it may call
  - Calling a tool outside the role = instant BLOCK

Configure in policy.yaml under `rbac:` section.
"""

from __future__ import annotations

import fnmatch
import os
import posixpath

import yaml

from agentwall.layer1.scopes import extract_paths, normalise_path_str
from agentwall.paths import resolve_config_path

DEFAULT_POLICY = resolve_config_path("policy.yaml")


class RBACEngine:
    def __init__(self, policy_path: str | None = None):
        path = policy_path or os.getenv("AGENTWALL_POLICY") or str(DEFAULT_POLICY)
        self._roles = self._load(path)

    def _load(self, path: str) -> dict:
        try:
            with open(path, encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            # Agent ids reach check() lowercased; a role named "FinanceBot" must still apply.
            return {str(name).lower(): role for name, role in (data.get("rbac") or {}).items()}
        except FileNotFoundError:
            return {}

    def reload(self):
        self.__init__()

    def check(self, call: dict) -> dict:
        """Returns {"allowed": bool, "reason": str}."""
        agent_id  = call.get("agent_id", "unknown")
        tool_name = call.get("tool_name", "")

        # Find role for agent (exact match, then prefix match, then default)
        role_config = (
            self._roles.get(agent_id)
            or self._roles.get(self._find_role_prefix(agent_id))
            or self._roles.get("default")
        )

        if not role_config:
            return {"allowed": True, "reason": "no_rbac_config"}

        allowed_tools = role_config.get("allowed_tools", [])
        deny_others   = role_config.get("deny_all_others", False)

        from agentwall.layer1.policy_engine import _glob, arg_values

        tool_permitted = any(
            fnmatch.fnmatchcase(str(tool_name).lower(), _glob(pat))
            for pat in allowed_tools
        )
        if allowed_tools and not tool_permitted and (deny_others or role_config.get("strict", False)):
            return {
                "allowed": False,
                "reason": (
                    f"RBAC: agent '{agent_id}' role does not permit tool '{tool_name}'. "
                    f"Allowed: {allowed_tools}"
                ),
            }

        # Check path restrictions with traversal & separator normalisation.
        if "allowed_paths" in role_config:
            args = call.get("arguments") or {}
            path_args = list(dict.fromkeys([*extract_paths(args), *filter(None, arg_values(args, "path"))]))
            for path_arg in path_args:
                norm_p = normalise_path_str(path_arg)
                if ".." in norm_p.split("/"):
                    return {
                        "allowed": False,
                        "reason": f"RBAC: path traversal '{path_arg}' denied for '{agent_id}'",
                    }
                resolved = posixpath.normpath(norm_p)
                allowed = any(
                    fnmatch.fnmatchcase(resolved.lower(), normalise_path_str(pattern).lower())
                    or fnmatch.fnmatchcase(norm_p.lower(), normalise_path_str(pattern).lower())
                    for pattern in role_config["allowed_paths"]
                )
                if not allowed:
                    return {
                        "allowed": False,
                        "reason": f"RBAC: path '{path_arg}' not in allowed paths for '{agent_id}'",
                    }

        return {"allowed": True, "reason": "rbac_pass"}

    def _find_role_prefix(self, agent_id: str) -> str | None:
        """Match agent_id against role prefixes (e.g., 'finance_*' matches 'finance_bot_1')."""
        for role_name in self._roles:
            if "*" in role_name and fnmatch.fnmatchcase(agent_id, role_name):
                return role_name
        return None
