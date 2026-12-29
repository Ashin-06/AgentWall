"""
Per-Agent Scopes & Resource Budgets.

Enforces least-privilege tool scopes, filesystem root scopes, and hard session budgets
per `agent_id`:
  - `max_calls_per_session`: total tool calls permitted in a session
  - `max_outbound_calls`: outbound/egress tool calls permitted in a session
  - `max_cost_usd`: cumulative estimated USD cost permitted in a session
  - `allowed_tools`: glob allowlist of permitted tools
  - `denied_tools`: glob denylist of forbidden tools (takes precedence)
  - `allowed_roots`: filesystem roots permitted for file-mutation tools

Configuration sources (in precedence order):
  1. Runtime `configure(agent_id, BudgetSpec(...))`
  2. Environment variable `AGENTWALL_AGENT_BUDGETS` (JSON mapping agent_id -> spec)
  3. `agent_budgets:` section in `config/policy.yaml`
"""

from __future__ import annotations

import fnmatch
import json
import os
import threading
from dataclasses import dataclass, field
from typing import Any

import yaml

from agentwall import intent_guard
from agentwall.layer1.scopes import check_path_scope, is_file_write_tool
from agentwall.paths import resolve_config_path

DEFAULT_POLICY = resolve_config_path("policy.yaml")


@dataclass
class BudgetSpec:
    max_calls_per_session: int | None = None
    max_outbound_calls: int | None = None
    max_cost_usd: float | None = None
    default_call_cost_usd: float = 0.01
    tool_costs: dict[str, float] = field(default_factory=dict)
    allowed_tools: list[str] = field(default_factory=list)
    denied_tools: list[str] = field(default_factory=list)
    allowed_roots: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BudgetSpec:
        return cls(
            max_calls_per_session=(
                int(raw["max_calls_per_session"]) if raw.get("max_calls_per_session") is not None else None
            ),
            max_outbound_calls=(
                int(raw["max_outbound_calls"]) if raw.get("max_outbound_calls") is not None else None
            ),
            max_cost_usd=float(raw["max_cost_usd"]) if raw.get("max_cost_usd") is not None else None,
            default_call_cost_usd=float(raw.get("default_call_cost_usd", 0.01)),
            tool_costs={str(k).lower(): float(v) for k, v in (raw.get("tool_costs") or {}).items()},
            allowed_tools=[str(x) for x in (raw.get("allowed_tools") or [])],
            denied_tools=[str(x) for x in (raw.get("denied_tools") or [])],
            allowed_roots=[str(x) for x in (raw.get("allowed_roots") or [])],
        )


@dataclass
class SessionUsage:
    calls: int = 0
    outbound_calls: int = 0
    cost_usd: float = 0.0


def _is_outbound_tool_name(tool_name: str) -> bool:
    words = set(intent_guard._name_words(tool_name))
    return bool(words & intent_guard._OUTBOUND_WORDS)


class AgentBudgetManager:
    """Thread-safe per-agent scope & session budget enforcer."""

    _instance: AgentBudgetManager | None = None

    @classmethod
    def instance(cls) -> AgentBudgetManager:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset(cls) -> None:
        cls._instance = None

    def __init__(self, policy_path: str | None = None):
        self._lock = threading.Lock()
        self._specs: dict[str, BudgetSpec] = {}
        self._usage: dict[tuple[str, str], SessionUsage] = {}
        self._load_from_policy(policy_path or os.getenv("AGENTWALL_POLICY") or str(DEFAULT_POLICY))
        self._load_from_env()

    def _load_from_policy(self, path: str) -> None:
        try:
            with open(path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
        except FileNotFoundError:
            return
        budgets = data.get("agent_budgets") or data.get("budgets") or {}
        if isinstance(budgets, dict):
            for agent_pattern, raw_spec in budgets.items():
                if isinstance(raw_spec, dict):
                    self._specs[str(agent_pattern)] = BudgetSpec.from_dict(raw_spec)

    def _load_from_env(self) -> None:
        raw = os.getenv("AGENTWALL_AGENT_BUDGETS", "").strip()
        if not raw:
            return
        try:
            parsed = json.loads(raw)
        except ValueError:
            return
        if isinstance(parsed, dict):
            for agent_pattern, raw_spec in parsed.items():
                if isinstance(raw_spec, dict):
                    self._specs[str(agent_pattern)] = BudgetSpec.from_dict(raw_spec)

    def configure(self, agent_pattern: str, spec: BudgetSpec | dict[str, Any]) -> None:
        parsed = spec if isinstance(spec, BudgetSpec) else BudgetSpec.from_dict(spec)
        with self._lock:
            self._specs[agent_pattern] = parsed

    def _resolve_spec(self, agent_id: str) -> BudgetSpec | None:
        if agent_id in self._specs:
            return self._specs[agent_id]
        for pattern, spec in self._specs.items():
            if "*" in pattern and fnmatch.fnmatchcase(agent_id, pattern):
                return spec
        return self._specs.get("default")

    def get_usage(self, agent_id: str, session_id: str) -> dict[str, Any]:
        with self._lock:
            u = self._usage.get((agent_id, session_id), SessionUsage())
            return {"calls": u.calls, "outbound_calls": u.outbound_calls, "cost_usd": round(u.cost_usd, 6)}

    def check_and_consume(self, call: dict[str, Any]) -> dict[str, Any]:
        """Check per-agent scopes & budgets and record consumption if permitted."""
        agent_id = str(call.get("agent_id") or "default")
        session_id = str(call.get("session_id") or "default")
        tool_name = str(call.get("tool_name") or "unknown")
        raw_args = call.get("arguments")
        arguments: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}

        with self._lock:
            spec = self._resolve_spec(agent_id)
            if spec is None:
                return {"allowed": True, "reason": "no_agent_budget"}

            # 1. Tool denylist (takes precedence).
            if spec.denied_tools and any(
                fnmatch.fnmatchcase(tool_name.lower(), pat.lower()) for pat in spec.denied_tools
            ):
                return {
                    "allowed": False,
                    "code": "TOOL_DENIED",
                    "reason": f"Agent scope: tool '{tool_name}' is explicitly denied for agent '{agent_id}'",
                }

            # 2. Tool allowlist.
            if spec.allowed_tools and not any(
                fnmatch.fnmatchcase(tool_name.lower(), pat.lower()) for pat in spec.allowed_tools
            ):
                return {
                    "allowed": False,
                    "code": "TOOL_NOT_ALLOWED",
                    "reason": (
                        f"Agent scope: tool '{tool_name}' is outside allowed_tools for agent '{agent_id}' "
                        f"(allowed: {spec.allowed_tools})"
                    ),
                }

            # 3. Per-agent filesystem roots.
            if spec.allowed_roots and is_file_write_tool(tool_name):
                violation = check_path_scope(tool_name, arguments, allowed_roots=spec.allowed_roots)
                if violation:
                    return {
                        "allowed": False,
                        "code": "ROOT_SCOPE_EXCEEDED",
                        "reason": f"Agent scope for '{agent_id}': {violation['reason']}",
                    }

            key = (agent_id, session_id)
            usage = self._usage.setdefault(key, SessionUsage())

            # 4. Max calls per session.
            if spec.max_calls_per_session is not None and usage.calls + 1 > spec.max_calls_per_session:
                return {
                    "allowed": False,
                    "code": "MAX_CALLS_EXCEEDED",
                    "reason": (
                        f"Agent budget exceeded for '{agent_id}': max_calls_per_session "
                        f"({spec.max_calls_per_session}) reached in session '{session_id}'"
                    ),
                    "usage": {"calls": usage.calls, "outbound_calls": usage.outbound_calls, "cost_usd": round(usage.cost_usd, 6)},
                }

            # 5. Max outbound calls per session.
            is_outbound = _is_outbound_tool_name(tool_name)
            if (
                is_outbound
                and spec.max_outbound_calls is not None
                and usage.outbound_calls + 1 > spec.max_outbound_calls
            ):
                return {
                    "allowed": False,
                    "code": "MAX_OUTBOUND_EXCEEDED",
                    "reason": (
                        f"Agent budget exceeded for '{agent_id}': max_outbound_calls "
                        f"({spec.max_outbound_calls}) reached in session '{session_id}'"
                    ),
                    "usage": {"calls": usage.calls, "outbound_calls": usage.outbound_calls, "cost_usd": round(usage.cost_usd, 6)},
                }

            # 6. Max cost USD per session.
            raw_cost = call.get("cost_usd")
            if raw_cost is not None:
                call_cost = float(raw_cost)
            else:
                call_cost = spec.tool_costs.get(tool_name.lower(), spec.default_call_cost_usd)

            if spec.max_cost_usd is not None and (usage.cost_usd + call_cost) > spec.max_cost_usd + 1e-9:
                return {
                    "allowed": False,
                    "code": "MAX_COST_EXCEEDED",
                    "reason": (
                        f"Agent budget exceeded for '{agent_id}': session cost "
                        f"(${usage.cost_usd + call_cost:.4f}) would exceed max_cost_usd (${spec.max_cost_usd:.4f})"
                    ),
                    "usage": {"calls": usage.calls, "outbound_calls": usage.outbound_calls, "cost_usd": round(usage.cost_usd, 6)},
                }

            usage.calls += 1
            if is_outbound:
                usage.outbound_calls += 1
            usage.cost_usd += call_cost
            return {
                "allowed": True,
                "reason": "budget_pass",
                "usage": {"calls": usage.calls, "outbound_calls": usage.outbound_calls, "cost_usd": round(usage.cost_usd, 6)},
            }
