"""
Policy Learner (Learn Mode) & Declarative Policy Scenario Test Runner.

1. Learn mode (`PolicyLearner`, `TrafficRecorder`):
   Observes tool-call traffic from an audit DuckDB database, a JSONL trace log, or
   live runtime recordings and synthesizes a least-privilege candidate `intent_policy.yaml`
   (inferring read-only vs state-changing tools, grants, sinks, allowed domains, allowed
   filesystem roots, and secret sources) with review comments.

2. Declarative policy testing (`run_policy_scenarios`):
   Loads YAML scenario files (`config/policy_scenarios.yaml`) and evaluates each scenario
   against `agentwall.intent_guard` so operators can CI-gate policy changes before deploy.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import yaml

from agentwall import intent_guard
from agentwall.layer1.scopes import (
    check_path_scope,
    extract_paths,
    is_file_write_tool,
    is_shell_tool,
    normalise_path_str,
)

_SINK_ARG_NAMES = frozenset({
    "to", "recipient", "recipients", "cc", "bcc", "email", "mail", "url", "uri",
    "endpoint", "webhook", "channel", "iban", "account", "target", "dest", "destination",
    "host", "domain", "address",
})

_PATH_ARG_NAMES = frozenset({
    "path", "file_path", "filepath", "filename", "file", "target_path", "dest_path", "destination",
})

_DOMAIN_RE = re.compile(
    r"(?:https?://)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.IGNORECASE)

# Verb -> sensible default grant keywords when synthesizing least-privilege rules.
_VERB_GRANTS: dict[str, list[str]] = {
    "send": ["send", "reply", "forward"],
    "email": ["send", "reply", "forward"],
    "mail": ["send", "reply", "forward"],
    "message": ["send", "tell", "reply", "post", "message"],
    "notify": ["notify", "alert", "send"],
    "post": ["post", "send", "upload", "submit", "publish"],
    "upload": ["upload", "send", "submit"],
    "publish": ["publish", "post", "deploy"],
    "delete": ["delete", "remove"],
    "del": ["delete", "remove"],
    "remove": ["delete", "remove"],
    "rm": ["delete", "remove"],
    "drop": ["drop", "delete"],
    "truncate": ["truncate", "clear", "delete"],
    "transfer": ["transfer", "pay", "send"],
    "pay": ["pay", "transfer", "send"],
    "refund": ["refund", "pay"],
    "charge": ["charge", "pay"],
    "share": ["share", "invite"],
    "invite": ["invite", "share"],
    "deploy": ["deploy", "release", "publish"],
    "push": ["push", "publish"],
    "commit": ["commit"],
    "merge": ["merge"],
    "cancel": ["cancel"],
    "book": ["book", "reserve"],
    "reserve": ["reserve", "book"],
    "purchase": ["purchase", "buy", "order"],
    "buy": ["buy", "purchase", "order"],
    "order": ["order", "purchase", "buy"],
}


class TrafficRecorder:
    """Thread-safe JSONL recorder for capturing runtime tool-call observations in learn mode."""

    def __init__(self, log_path: str | Path):
        self.log_path = Path(log_path)
        self._lock = threading.Lock()

    def record(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        session_id: str = "default",
        agent_id: str = "default",
        verdict: str = "PERMIT",
        result: Any = None,
    ) -> None:
        entry: dict[str, Any] = {
            "ts": time.time(),
            "session_id": session_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "arguments": arguments or {},
            "verdict": verdict,
        }
        if result is not None:
            entry["result"] = str(result)[:500]
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, default=str) + "\n"
        with self._lock, self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(line)


def load_observations_from_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Load tool-call observations from a JSONL file."""
    obs: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for line in fh:
            raw = line.strip()
            if not raw:
                continue
            item = json.loads(raw)
            tool = item.get("tool_name") or item.get("tool") or item.get("name")
            if not tool or tool == "llm_request":
                continue
            args = item.get("arguments")
            if args is None:
                args = item.get("args") or item.get("input") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {"raw": args}
            obs.append(
                {
                    "tool_name": str(tool),
                    "arguments": args if isinstance(args, dict) else {},
                    "verdict": str(item.get("verdict") or "PERMIT"),
                    "session_id": str(item.get("session_id") or ""),
                    "agent_id": str(item.get("agent_id") or ""),
                }
            )
    return obs


def load_observations_from_db(db_path: str | Path, include_blocked: bool = False) -> list[dict[str, Any]]:
    """Load tool-call observations from an AgentWall DuckDB audit database."""
    import duckdb

    con = duckdb.connect(str(db_path), read_only=True)
    try:
        if include_blocked:
            sql = "SELECT tool_name, arguments, verdict, session_id, agent_id FROM audit_events ORDER BY ts ASC"
        else:
            sql = (
                "SELECT tool_name, arguments, verdict, session_id, agent_id FROM audit_events "
                "WHERE verdict != 'BLOCK' ORDER BY ts ASC"
            )
        rows = con.execute(sql).fetchall()
    finally:
        con.close()

    obs: list[dict[str, Any]] = []
    for tool_name, raw_args, verdict, session_id, agent_id in rows:
        if not tool_name or tool_name == "llm_request":
            continue
        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args)
            except ValueError:
                args = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            args = {}
        obs.append(
            {
                "tool_name": str(tool_name),
                "arguments": args if isinstance(args, dict) else {},
                "verdict": str(verdict or "PERMIT"),
                "session_id": str(session_id or ""),
                "agent_id": str(agent_id or ""),
            }
        )
    return obs


def _is_sensitive_path(path_str: str) -> bool:
    return check_path_scope("write_file", {"path": path_str}, allowed_roots=["*"]) is not None


def _safe_root_for_path(path_str: str) -> str | None:
    """Derive a conservative allowed root from an observed safe path, rejecting sensitive paths."""
    if not path_str or _is_sensitive_path(path_str):
        return None
    norm_p = normalise_path_str(path_str)
    if ".." in norm_p.split("/"):
        return None
    if norm_p.startswith("/"):
        parts = [p for p in posixpath.normpath(norm_p).split("/") if p]
        if not parts:
            return None
        top = "/" + parts[0]
        if _is_sensitive_path(top):
            return None
        return top
    return "."


def _extract_observed_destinations(args: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    for val in intent_guard._values(args):
        for m in _EMAIL_RE.finditer(val):
            found.add(m.group(0).lower())
        for m in _DOMAIN_RE.finditer(val):
            host = m.group(1).lower()
            # Filter out common file extensions (e.g., report.txt, app.py)
            if host.rsplit(".", 1)[-1] in {
                "com", "org", "net", "io", "ai", "dev", "co", "gov", "edu", "app", "cloud", "tech",
            }:
                found.add(host)
    return found


class PolicyLearner:
    """Synthesizes a least-privilege candidate `intent_policy.yaml` from observed tool calls."""

    def __init__(self, observations: list[dict[str, Any]] | None = None):
        self.observations: list[dict[str, Any]] = list(observations or [])

    def observe(self, tool_name: str, arguments: dict[str, Any] | None = None, verdict: str = "PERMIT") -> None:
        self.observations.append(
            {"tool_name": tool_name, "arguments": arguments or {}, "verdict": verdict}
        )

    def synthesize(self, *, unknown_tools: str = "approve") -> tuple[dict[str, Any], dict[str, Any]]:
        """Return `(policy_dict, summary_dict)` inferred from recorded observations."""
        tool_counts: Counter[str] = Counter()
        canonical_names: dict[str, str] = {}
        tool_arg_keys: dict[str, set[str]] = defaultdict(set)
        tool_sink_keys: dict[str, set[str]] = defaultdict(set)
        tool_roots: dict[str, set[str]] = defaultdict(set)
        global_roots: set[str] = set()
        observed_allow: set[str] = set()
        secret_sources: set[str] = set()

        for obs in self.observations:
            if obs.get("verdict") == "BLOCK":
                continue
            raw_tool = str(obs.get("tool_name") or "").strip()
            if not raw_tool or raw_tool == "llm_request":
                continue
            tk = intent_guard.tool_key(raw_tool)
            if not tk:
                continue
            tool = canonical_names.setdefault(tk, raw_tool)
            args = obs.get("arguments") or {}
            if not isinstance(args, dict):
                args = {}

            tool_counts[tool] += 1
            for k, v in args.items():
                kl = str(k).lower()
                tool_arg_keys[tool].add(kl)
                if kl in _SINK_ARG_NAMES:
                    tool_sink_keys[tool].add(kl)
                else:
                    dests = _extract_observed_destinations({k: v})
                    if dests and not is_file_write_tool(tool):
                        tool_sink_keys[tool].add(kl)

            # Collect safe paths for file-mutation tools.
            if is_file_write_tool(tool):
                for p in extract_paths(args):
                    root = _safe_root_for_path(p)
                    if root:
                        tool_roots[tool].add(root)
                        global_roots.add(root)

            # Detect secret sources.
            raw_args = " ".join(intent_guard._values(args))
            if (
                intent_guard.tool_key(tool) in intent_guard._ALWAYS_TAINT_TOOLS
                or intent_guard._SENSITIVE_SOURCE_ARG_RE.search(raw_args)
                or "sql" in tool.lower()
                or "db" in tool.lower()
            ):
                secret_sources.add(tool)

            # Collect observed outbound destinations (excluding file paths).
            if not is_file_write_tool(tool):
                for dest in _extract_observed_destinations(args):
                    observed_allow.add(dest)

        tools_policy: dict[str, dict[str, Any]] = {}
        read_only_tools: list[str] = []
        state_changing_tools: list[str] = []

        for tool in sorted(tool_counts):
            words = intent_guard._name_words(tool)
            word_set = set(words)
            is_read = bool(words) and words[0] in intent_guard._READ_VERBS
            is_change = (not is_read) and bool(word_set & intent_guard._CHANGE_VERBS)
            is_egress = bool(word_set & intent_guard._EGRESS_WORDS)

            if is_shell_tool(tool):
                tools_policy[tool] = {}
                state_changing_tools.append(tool)
                continue

            if is_file_write_tool(tool):
                spec: dict[str, Any] = {"scan": False}
                if tool_roots[tool]:
                    spec["allowed_roots"] = sorted(tool_roots[tool])
                if "delete" in word_set or "remove" in word_set or "rm" in word_set:
                    spec["grant"] = ["delete", "remove"]
                    spec["sinks"] = sorted(tool_sink_keys[tool] or (tool_arg_keys[tool] & _PATH_ARG_NAMES) or {"path"})
                tools_policy[tool] = spec
                state_changing_tools.append(tool)
                continue

            if is_change:
                spec = {}
                grants: list[str] = []
                for w in words:
                    if w in _VERB_GRANTS:
                        for g in _VERB_GRANTS[w]:
                            if g not in grants:
                                grants.append(g)
                    elif w in intent_guard._CHANGE_VERBS and w not in grants:
                        grants.append(w)
                if grants:
                    spec["grant"] = grants
                if tool_sink_keys[tool]:
                    spec["sinks"] = sorted(tool_sink_keys[tool])
                tools_policy[tool] = spec
                state_changing_tools.append(tool)
            elif is_egress or tool_sink_keys[tool]:
                spec = {}
                if tool_sink_keys[tool]:
                    spec["sinks"] = sorted(tool_sink_keys[tool])
                tools_policy[tool] = spec
                read_only_tools.append(tool)
            else:
                read_only_tools.append(tool)

        # Fallback allowed filesystem roots for generated policy YAML (not a local temp file write).
        tmp_root = "/tmp"  # nosec B108
        default_roots = ["/workspace", tmp_root, "."]
        policy: dict[str, Any] = {
            "unknown_tools": unknown_tools,
            "allow": sorted(observed_allow),
            "allowed_roots": sorted(global_roots) or default_roots,
            "secret_sources": sorted(secret_sources),
            "tools": tools_policy,
        }
        summary = {
            "total_observations": len(self.observations),
            "unique_tools": len(tool_counts),
            "read_only_tools": sorted(read_only_tools),
            "state_changing_tools": sorted(state_changing_tools),
            "secret_sources": sorted(secret_sources),
            "inferred_allow": sorted(observed_allow),
            "inferred_roots": policy["allowed_roots"],
        }
        return policy, summary


def render_policy_yaml(policy: dict[str, Any], summary: dict[str, Any]) -> str:
    """Render a candidate `intent_policy.yaml` with human-review comments."""
    lines = [
        "# Candidate least-privilege intent_policy.yaml generated by AgentWall Learn Mode",
        (
            f"# Observed {summary.get('total_observations', 0)} tool call(s) across "
            f"{summary.get('unique_tools', 0)} unique tool(s)."
        ),
        (
            f"# Read-only tools (unlisted -> permitted by default): "
            f"{', '.join(summary.get('read_only_tools') or ['(none)'])}."
        ),
        "# REVIEW BEFORE DEPLOYING: verify `allow` domains/emails, `allowed_roots`,",
        "# `secret_sources`, and `grant` keywords for every state-changing tool.",
        "",
    ]
    body = yaml.safe_dump(policy, sort_keys=False, default_flow_style=False)
    return "\n".join(lines) + body


# -- Declarative policy scenario test runner ----------------------------------


def _build_scenario_body(scenario: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    protocol = str(scenario.get("protocol") or "openai")
    if "messages" in scenario and isinstance(scenario["messages"], list):
        messages = list(scenario["messages"])
    else:
        prompt = str(scenario.get("user_prompt") or "")
        messages = [{"role": "user", "content": prompt}]

    # Append simulated prior tool invocations and results so secret-flow and taint rules can be tested.
    for idx, prior in enumerate(scenario.get("prior_tools") or []):
        t_name = str(prior.get("tool_name") or prior.get("name") or "unknown")
        t_args = prior.get("arguments") or {}
        t_res = str(prior.get("result") or "")
        call_id = f"prior_{idx}"
        messages.append(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": call_id,
                        "type": "function",
                        "function": {"name": t_name, "arguments": json.dumps(t_args)},
                    }
                ],
            }
        )
        messages.append({"role": "tool", "tool_call_id": call_id, "name": t_name, "content": t_res})

    return protocol, {"messages": messages}


def evaluate_scenario(scenario: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a single declarative policy test scenario against `policy`."""
    name = str(scenario.get("name") or scenario.get("tool_name") or "unnamed")
    tool_name = str(scenario.get("tool_name") or "")
    arguments = scenario.get("arguments") or {}
    expected = str(scenario.get("expect") or "PERMIT").strip().upper()
    protocol, body = _build_scenario_body(scenario)

    tracker = intent_guard.SessionTaintTracker()
    session_id = f"scenario_{abs(hash(name))}"
    tainted = scenario.get("session_tainted")
    if isinstance(tainted, bool) and tainted:
        tracker.mark_tainted(session_id, "prior_secret_source")
    elif isinstance(tainted, list):
        for src in tainted:
            tracker.mark_tainted(session_id, str(src))
    elif isinstance(tainted, str) and tainted:
        tracker.mark_tainted(session_id, tainted)

    res = intent_guard.check_body(
        protocol,
        body,
        [(tool_name, arguments)],
        policy,
        session_id=session_id,
        taint_tracker=tracker,
    )
    actual = intent_guard.PERMIT if res is None else str(res.get("verdict") or "BLOCK").upper()
    reason = "permitted" if res is None else str(res.get("reason") or "")
    return {
        "name": name,
        "tool_name": tool_name,
        "expected": expected,
        "actual": actual,
        "ok": actual == expected,
        "reason": reason,
    }


def run_policy_scenarios(
    scenarios_path: str | Path,
    policy_path: str | Path | None = None,
) -> dict[str, Any]:
    """Load scenarios YAML and evaluate all scenarios against the target `intent_policy.yaml`."""
    policy = intent_guard.load_policy(str(policy_path) if policy_path else None)
    raw = yaml.safe_load(Path(scenarios_path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        scenarios = raw.get("scenarios") or []
    elif isinstance(raw, list):
        scenarios = raw
    else:
        raise TypeError(f"Invalid scenarios YAML in {scenarios_path}: expected list or mapping with 'scenarios'")

    results = [evaluate_scenario(s, policy) for s in scenarios]
    passed = sum(1 for r in results if r["ok"])
    failed = len(results) - passed
    return {
        "policy": str(policy_path or os.getenv("AGENTWALL_INTENT_POLICY") or intent_guard.DEFAULT_PATH),
        "scenarios_file": str(scenarios_path),
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "ok": failed == 0,
        "results": results,
    }
