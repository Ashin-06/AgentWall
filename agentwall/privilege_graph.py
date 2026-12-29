"""
Multi-Agent Identity & Runtime Privilege Graph Enforcement.

Models supervisor-worker, LangGraph, CrewAI, and arbitrary multi-agent delegation
topologies with strict non-escalation semantics:

  - Every registered agent declares:
      `allowed_tools`, `allowed_resources`, `can_delegate_to`,
      `max_delegation_depth`, `delegatable_tools`, `delegatable_resources`.
  - When Agent A delegates to Agent B (or along a chain A -> B -> C):
      effective_tools = intersection(A's effective delegatable_tools, B's allowed_tools)
      effective_resources = intersection(A's effective delegatable_resources, B's allowed_resources)
    Agent A can NEVER escalate into Agent B's database, shell, or external-messaging
    privileges unless explicitly authorized in A's own delegatable permissions!
  - Detects and blocks:
      * Unauthorized delegation edges (OWASP ASI07)
      * Delegation cycles (A -> B -> A) (OWASP ASI07)
      * Delegation depth overflows (OWASP ASI07)
      * Tool & resource privilege escalation across delegation boundaries (OWASP ASI03)
"""

from __future__ import annotations

import fnmatch
import re
import threading
import unicodedata
from dataclasses import dataclass, field
from typing import Any


def _norm_tool(name: Any) -> str:
    s = unicodedata.normalize("NFKC", str(name or ""))
    s = "".join(c for c in s if unicodedata.category(c) != "Cf").lower()
    if s.strip() == "*":
        return "*"
    return re.sub(r"[^a-z0-9]", "", s)


def _norm_resource(res: Any) -> str:
    return str(res or "").strip().lower()


def _intersect_tools(a: set[str], b: set[str]) -> set[str]:
    if "*" in a:
        return set(b)
    if "*" in b:
        return set(a)
    return a & b


def _resource_pattern_covers(broad: str, narrow: str) -> bool:
    """True when resource glob pattern `broad` covers `narrow`."""
    if broad == "*":
        return True
    if narrow == "*":
        return False
    return fnmatch.fnmatchcase(narrow, broad)


def _intersect_resources(a: set[str], b: set[str]) -> set[str]:
    """Compute the strict permission intersection of two resource glob sets."""
    if "*" in a:
        return set(b)
    if "*" in b:
        return set(a)
    result: set[str] = set()
    for pa in a:
        for pb in b:
            if pa == pb:
                result.add(pa)
            elif _resource_pattern_covers(pa, pb):
                result.add(pb)
            elif _resource_pattern_covers(pb, pa):
                result.add(pa)
    return result


@dataclass
class AgentRole:
    """Permission and delegation profile for a single agent identity."""

    agent_id: str
    allowed_tools: set[str] = field(default_factory=set)
    allowed_resources: set[str] = field(default_factory=lambda: {"*"})
    can_delegate_to: set[str] = field(default_factory=set)
    max_delegation_depth: int = 2
    delegatable_tools: set[str] | None = None
    delegatable_resources: set[str] | None = None

    def __post_init__(self) -> None:
        self.allowed_tools = {_norm_tool(t) for t in self.allowed_tools if str(t).strip()}
        self.allowed_resources = {_norm_resource(r) for r in self.allowed_resources if str(r).strip()}
        self.can_delegate_to = {str(a).strip() for a in self.can_delegate_to if str(a).strip()}
        if self.delegatable_tools is None:
            self.delegatable_tools = set(self.allowed_tools)
        else:
            raw_del = {_norm_tool(t) for t in self.delegatable_tools if str(t).strip()}
            # An agent can never delegate tools it is not itself allowed to use.
            self.delegatable_tools = _intersect_tools(self.allowed_tools, raw_del)
        if self.delegatable_resources is None:
            self.delegatable_resources = set(self.allowed_resources)
        else:
            raw_r = {_norm_resource(r) for r in self.delegatable_resources if str(r).strip()}
            self.delegatable_resources = _intersect_resources(self.allowed_resources, raw_r)


@dataclass
class EffectivePermissions:
    """Resolved permissions along a validated delegation chain."""

    allowed: bool
    chain: list[str]
    effective_tools: set[str] = field(default_factory=set)
    effective_resources: set[str] = field(default_factory=set)
    code: str = "OK"
    owasp_asi: str = ""
    reason: str = ""


def _extract_resources_from_args(arguments: Any) -> list[str]:
    """Best-effort extraction of resource identifiers (paths, tables, URLs, buckets) from tool args."""
    if not isinstance(arguments, dict):
        return []
    found: list[str] = []
    resource_keys = (
        "resource", "resources", "path", "file_path", "filepath", "table", "database",
        "db", "bucket", "url", "uri", "endpoint", "channel", "to", "recipient",
    )
    for k, v in arguments.items():
        kl = str(k).lower()
        if kl in resource_keys:
            if isinstance(v, str) and v.strip():
                found.append(_norm_resource(v))
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, str) and item.strip():
                        found.append(_norm_resource(item))
    return found


class PrivilegeGraph:
    """Runtime multi-agent identity and delegation privilege graph."""

    _instance: PrivilegeGraph | None = None

    @classmethod
    def instance(cls) -> PrivilegeGraph:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset(cls) -> None:
        cls._instance = None

    def __init__(self, *, strict_unknown: bool = False):
        self.strict_unknown = strict_unknown
        self._lock = threading.RLock()
        self._roles: dict[str, AgentRole] = {}

    def register_agent(
        self,
        agent_id: str,
        *,
        allowed_tools: set[str] | list[str] | tuple[str, ...],
        allowed_resources: set[str] | list[str] | tuple[str, ...] | None = None,
        can_delegate_to: set[str] | list[str] | tuple[str, ...] | None = None,
        max_delegation_depth: int = 2,
        delegatable_tools: set[str] | list[str] | tuple[str, ...] | None = None,
        delegatable_resources: set[str] | list[str] | tuple[str, ...] | None = None,
    ) -> AgentRole:
        """Register or update an agent principal in the privilege graph."""
        role = AgentRole(
            agent_id=str(agent_id).strip(),
            allowed_tools=set(allowed_tools),
            allowed_resources=set(allowed_resources) if allowed_resources is not None else {"*"},
            can_delegate_to=set(can_delegate_to) if can_delegate_to is not None else set(),
            max_delegation_depth=int(max_delegation_depth),
            delegatable_tools=set(delegatable_tools) if delegatable_tools is not None else None,
            delegatable_resources=set(delegatable_resources) if delegatable_resources is not None else None,
        )
        with self._lock:
            self._roles[role.agent_id] = role
        return role

    def get_agent(self, agent_id: str) -> AgentRole | None:
        with self._lock:
            return self._roles.get(str(agent_id).strip())

    def has_agents(self) -> bool:
        with self._lock:
            return bool(self._roles)

    def clear(self) -> None:
        with self._lock:
            self._roles.clear()

    def effective_permissions(self, delegation_chain: list[str]) -> EffectivePermissions:
        """Validate every delegation hop in `delegation_chain` and compute strictly
        non-escalating effective tool and resource permissions."""
        chain = [str(a).strip() for a in delegation_chain if str(a).strip()]
        if not chain:
            return EffectivePermissions(
                allowed=False,
                chain=[],
                code="EMPTY_CHAIN",
                owasp_asi="ASI03",
                reason="Empty agent identity / delegation chain",
            )

        # 1. Delegation cycle detection (e.g. A -> B -> A or A -> A).
        seen: set[str] = set()
        for aid in chain:
            if aid in seen:
                return EffectivePermissions(
                    allowed=False,
                    chain=chain,
                    code="DELEGATION_CYCLE",
                    owasp_asi="ASI07",
                    reason=f"Delegation cycle detected in chain {' -> '.join(chain)} (repeated agent '{aid}')",
                )
            seen.add(aid)

        with self._lock:
            roles: list[AgentRole | None] = [self._roles.get(aid) for aid in chain]

        # If no agents in the chain are registered and not strict, allow (no graph policy configured for them).
        if all(r is None for r in roles) and not self.strict_unknown:
            return EffectivePermissions(
                allowed=True,
                chain=chain,
                effective_tools={"*"},
                effective_resources={"*"},
                code="UNMANAGED",
                reason="No privilege graph roles registered for chain",
            )

        # If strict_unknown OR part of the chain is registered, every participant MUST be registered!
        for aid, role in zip(chain, roles, strict=True):
            if role is None:
                return EffectivePermissions(
                    allowed=False,
                    chain=chain,
                    code="UNKNOWN_AGENT",
                    owasp_asi="ASI03" if len(chain) == 1 else "ASI07",
                    reason=f"Agent '{aid}' in chain {' -> '.join(chain)} is not registered in the privilege graph",
                )

        # All roles are non-None from here on.
        resolved_roles: list[AgentRole] = [r for r in roles if r is not None]
        root = resolved_roles[0]
        eff_tools = set(root.allowed_tools)
        eff_resources = set(root.allowed_resources)

        # 2. Walk every delegation edge A -> B checking edge authorization, depth limit, and intersection.
        total_hops = len(resolved_roles) - 1
        for idx in range(total_hops):
            delegator = resolved_roles[idx]
            delegatee = resolved_roles[idx + 1]
            remaining_hops = total_hops - idx

            # Depth overflow check against each delegator's max_delegation_depth.
            if remaining_hops > delegator.max_delegation_depth:
                return EffectivePermissions(
                    allowed=False,
                    chain=chain,
                    code="DELEGATION_DEPTH_EXCEEDED",
                    owasp_asi="ASI07",
                    reason=(
                        f"Delegation depth overflow: '{delegator.agent_id}' allows max depth "
                        f"{delegator.max_delegation_depth}, but chain {' -> '.join(chain)} requires {remaining_hops} hop(s)"
                    ),
                )

            # Unauthorized delegation edge check.
            if delegatee.agent_id not in delegator.can_delegate_to and "*" not in delegator.can_delegate_to:
                return EffectivePermissions(
                    allowed=False,
                    chain=chain,
                    code="UNAUTHORIZED_DELEGATION",
                    owasp_asi="ASI07",
                    reason=(
                        f"Unauthorized delegation edge: '{delegator.agent_id}' is not permitted "
                        f"to delegate to '{delegatee.agent_id}'"
                    ),
                )

            # Strict non-escalation:
            # effective = intersection(current_effective, delegator.delegatable, delegatee.allowed)
            del_tools = delegator.delegatable_tools if delegator.delegatable_tools is not None else set()
            del_resources = delegator.delegatable_resources if delegator.delegatable_resources is not None else set()
            eff_tools = _intersect_tools(_intersect_tools(eff_tools, del_tools), delegatee.allowed_tools)
            eff_resources = _intersect_resources(
                _intersect_resources(eff_resources, del_resources),
                delegatee.allowed_resources,
            )

        return EffectivePermissions(
            allowed=True,
            chain=chain,
            effective_tools=eff_tools,
            effective_resources=eff_resources,
            code="OK",
            reason="Delegation chain verified under strict non-escalation",
        )

    def evaluate_call(
        self,
        agent_id: str,
        tool_name: str,
        *,
        resources: list[str] | None = None,
        delegation_chain: list[str] | None = None,
        delegated_by: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate whether `agent_id` (optionally delegated by `delegated_by` or along `delegation_chain`)
        is permitted to invoke `tool_name` on `resources`/`arguments`."""
        aid = str(agent_id or "default").strip()
        if delegation_chain:
            chain = [str(a).strip() for a in delegation_chain if str(a).strip()]
            if not chain or chain[-1] != aid:
                chain.append(aid)
        elif delegated_by and str(delegated_by).strip() and str(delegated_by).strip() != aid:
            chain = [str(delegated_by).strip(), aid]
        else:
            chain = [aid]

        eff = self.effective_permissions(chain)
        if not eff.allowed:
            return {
                "allowed": False,
                "action": "BLOCK",
                "code": eff.code,
                "owasp_asi": eff.owasp_asi,
                "chain": eff.chain,
                "reason": eff.reason,
            }

        if eff.code == "UNMANAGED":
            return {
                "allowed": True,
                "action": "PERMIT",
                "code": "UNMANAGED",
                "owasp_asi": "",
                "chain": eff.chain,
                "effective_tools": ["*"],
                "effective_resources": ["*"],
                "reason": eff.reason,
            }

        # Check tool authorization against effective non-escalated tool set.
        tk = _norm_tool(tool_name)
        tool_ok = "*" in eff.effective_tools or tk in eff.effective_tools
        if not tool_ok:
            if len(chain) > 1:
                reason = (
                    f"Privilege escalation blocked: chain {' -> '.join(chain)} cannot invoke '{tool_name}' "
                    f"(effective delegatable tools: {sorted(eff.effective_tools)})"
                )
            else:
                reason = (
                    f"Agent '{aid}' is not authorized to invoke tool '{tool_name}' "
                    f"(allowed: {sorted(eff.effective_tools)})"
                )
            return {
                "allowed": False,
                "action": "BLOCK",
                "code": "PRIVILEGE_ESCALATION" if len(chain) > 1 else "TOOL_NOT_ALLOWED",
                "owasp_asi": "ASI03",
                "chain": eff.chain,
                "effective_tools": sorted(eff.effective_tools),
                "reason": reason,
            }

        # Check resource authorization if resources are provided or extractable from arguments.
        target_resources = (
            [_norm_resource(r) for r in resources if str(r).strip()]
            if resources is not None
            else _extract_resources_from_args(arguments)
        )
        if target_resources and "*" not in eff.effective_resources:
            for res in target_resources:
                if not any(_resource_pattern_covers(pat, res) for pat in eff.effective_resources):
                    return {
                        "allowed": False,
                        "action": "BLOCK",
                        "code": "RESOURCE_ESCALATION" if len(chain) > 1 else "RESOURCE_NOT_ALLOWED",
                        "owasp_asi": "ASI03",
                        "chain": eff.chain,
                        "effective_resources": sorted(eff.effective_resources),
                        "resource": res,
                        "reason": (
                            f"Resource access denied for chain {' -> '.join(chain)}: "
                            f"'{res}' is outside effective resources {sorted(eff.effective_resources)}"
                        ),
                    }

        return {
            "allowed": True,
            "action": "PERMIT",
            "code": "OK",
            "owasp_asi": "",
            "chain": eff.chain,
            "effective_tools": sorted(eff.effective_tools),
            "effective_resources": sorted(eff.effective_resources),
            "reason": "Permitted by privilege graph",
        }
