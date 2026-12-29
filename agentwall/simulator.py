"""
Runtime Policy Simulator & Side-by-Side Policy Diff Engine.

Dry-runs a recorded trace of agent tool calls (JSONL or JSON list) against an
`intent_policy.yaml` without executing any tools, or compares two policies side-by-side
(`--policy old.yaml --compare new.yaml`) to surface:
  - Verdict counts (`PERMIT`, `APPROVE`, `BLOCK`)
  - Newly blocked calls (`PERMIT/APPROVE -> BLOCK`, `PERMIT -> APPROVE`)
  - Newly allowed calls (`BLOCK/APPROVE -> PERMIT`)
  - Collected structured `flow_evidence` for every data-flow / session-taint hit
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from agentwall import intent_guard
from agentwall.dataflow import DataFlowFirewall
from agentwall.policy_learner import _build_scenario_body

_SEVERITY_RANK = {"PERMIT": 0, "APPROVE": 1, "BLOCK": 2}


def load_trace(path: str | Path) -> list[dict[str, Any]]:
    """Load a recorded agent-call trace from JSONL or JSON array/object (`calls`/`events`)."""
    p = Path(path)
    raw = p.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    if raw[0] in ("[", "{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [item for item in parsed if isinstance(item, dict)]
            if isinstance(parsed, dict):
                if isinstance(parsed.get("calls"), list):
                    return [item for item in parsed["calls"] if isinstance(item, dict)]
                if isinstance(parsed.get("events"), list):
                    return [item for item in parsed["events"] if isinstance(item, dict)]
                return [parsed]
        except ValueError:
            pass
    entries: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        if isinstance(item, dict):
            entries.append(item)
    return entries


def _normalize_trace_entry(entry: dict[str, Any], index: int) -> dict[str, Any]:
    tool_name = str(entry.get("tool_name") or entry.get("tool") or entry.get("name") or "")
    args = entry.get("arguments")
    if args is None:
        args = entry.get("args") or entry.get("input") or {}
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {"raw": args}
    return {
        "index": index,
        "id": str(entry.get("id") or entry.get("call_id") or f"call_{index}"),
        "session_id": str(entry.get("session_id") or "sim_default"),
        "agent_id": str(entry.get("agent_id") or "default"),
        "tool_name": tool_name,
        "arguments": args if isinstance(args, dict) else {},
        "user_prompt": str(entry.get("user_prompt") or entry.get("prompt") or ""),
        "messages": entry.get("messages"),
        "prior_tools": entry.get("prior_tools") or [],
        "result": entry.get("result"),
        "session_tainted": entry.get("session_tainted"),
        "protocol": str(entry.get("protocol") or "openai"),
    }


def simulate_trace(
    trace: list[dict[str, Any]],
    policy: dict[str, Any] | str | Path,
) -> dict[str, Any]:
    """Dry-run `trace` against `policy` without executing any tools.

    Maintains per-session taint and stateful `DataFlowFirewall` across calls in the same
    `session_id` when trace entries include prior `result` outputs.
    """
    pol = policy if isinstance(policy, dict) else intent_guard.load_policy(str(policy))
    tracker = intent_guard.SessionTaintTracker()
    firewall = DataFlowFirewall()

    counts: Counter[str] = Counter()
    results: list[dict[str, Any]] = []
    flow_events: list[dict[str, Any]] = []

    for idx, raw_entry in enumerate(trace):
        entry = _normalize_trace_entry(raw_entry, idx)
        if not entry["tool_name"] or entry["tool_name"] == "llm_request":
            continue

        sid = entry["session_id"]
        tainted = entry["session_tainted"]
        if isinstance(tainted, bool) and tainted:
            tracker.mark_tainted(sid, "trace_taint")
        elif isinstance(tainted, list):
            for s in tainted:
                tracker.mark_tainted(sid, str(s))
        elif isinstance(tainted, str) and tainted:
            tracker.mark_tainted(sid, tainted)

        scenario_like = {
            "protocol": entry["protocol"],
            "user_prompt": entry["user_prompt"],
            "prior_tools": entry["prior_tools"],
        }
        if isinstance(entry["messages"], list):
            scenario_like["messages"] = entry["messages"]
        protocol, body = _build_scenario_body(scenario_like)

        res = intent_guard.check_body(
            protocol,
            body,
            [(entry["tool_name"], entry["arguments"])],
            pol,
            session_id=sid,
            taint_tracker=tracker,
            agent_id=entry["agent_id"],
            dataflow_firewall=firewall,
        )
        verdict = intent_guard.PERMIT if res is None else str(res.get("verdict") or "BLOCK").upper()
        reason = "permitted" if res is None else str(res.get("reason") or "")
        fe = list(res.get("flow_evidence") or []) if isinstance(res, dict) else []

        # If this simulated call had a recorded `result`, feed it into stateful dataflow for subsequent calls.
        if entry["result"] is not None:
            tk = intent_guard.tool_key(entry["tool_name"])
            sources = set(pol.get("secret_sources") or [])
            extra_taint = set(pol.get("taint_sources") or [])
            is_always = tk in intent_guard._ALWAYS_TAINT_TOOLS or tk in extra_taint
            is_sec = tk in sources or is_always
            firewall.record_tool_output(
                sid,
                entry["tool_name"],
                entry["result"],
                arguments=entry["arguments"],
                policy=pol,
                is_secret_source=is_sec,
                is_always_taint=is_always,
            )
            for src in firewall.get_session_taint_sources(sid):
                tracker.mark_tainted(sid, src)

        counts[verdict] += 1
        rec = {
            "index": entry["index"],
            "id": entry["id"],
            "session_id": sid,
            "agent_id": entry["agent_id"],
            "tool_name": entry["tool_name"],
            "verdict": verdict,
            "reason": reason,
            "flow_evidence": fe,
        }
        results.append(rec)
        if fe:
            flow_events.append({"id": entry["id"], "tool_name": entry["tool_name"], "flow_evidence": fe})

    return {
        "policy_path": pol.get("path"),
        "policy_sha256": pol.get("sha256"),
        "total_calls": len(results),
        "verdict_counts": {
            "PERMIT": counts.get("PERMIT", 0),
            "APPROVE": counts.get("APPROVE", 0),
            "BLOCK": counts.get("BLOCK", 0),
        },
        "results": results,
        "flow_events": flow_events,
    }


def diff_policies(
    trace: list[dict[str, Any]],
    old_policy: dict[str, Any] | str | Path,
    new_policy: dict[str, Any] | str | Path,
) -> dict[str, Any]:
    """Compare two policies side-by-side over the same recorded trace."""
    old_report = simulate_trace(trace, old_policy)
    new_report = simulate_trace(trace, new_policy)

    newly_blocked: list[dict[str, Any]] = []
    newly_allowed: list[dict[str, Any]] = []
    newly_restricted: list[dict[str, Any]] = []
    newly_relaxed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []

    for r_old, r_new in zip(old_report["results"], new_report["results"], strict=True):
        v_old = r_old["verdict"]
        v_new = r_new["verdict"]
        if v_old == v_new:
            continue
        diff_item = {
            "index": r_old["index"],
            "id": r_old["id"],
            "tool_name": r_old["tool_name"],
            "session_id": r_old["session_id"],
            "old_verdict": v_old,
            "new_verdict": v_new,
            "old_reason": r_old["reason"],
            "new_reason": r_new["reason"],
            "flow_evidence": r_new["flow_evidence"],
        }
        changed.append(diff_item)
        if _SEVERITY_RANK.get(v_new, 0) > _SEVERITY_RANK.get(v_old, 0):
            newly_restricted.append(diff_item)
            if (v_new in ("BLOCK", "APPROVE") and v_old == "PERMIT") or v_new == "BLOCK":
                newly_blocked.append(diff_item)
        else:
            newly_relaxed.append(diff_item)
            if v_new == "PERMIT":
                newly_allowed.append(diff_item)

    return {
        "total_calls": old_report["total_calls"],
        "old_policy": {
            "path": old_report["policy_path"],
            "sha256": old_report["policy_sha256"],
            "verdict_counts": old_report["verdict_counts"],
        },
        "new_policy": {
            "path": new_report["policy_path"],
            "sha256": new_report["policy_sha256"],
            "verdict_counts": new_report["verdict_counts"],
        },
        "changed_count": len(changed),
        "newly_blocked": newly_blocked,
        "newly_allowed": newly_allowed,
        "newly_restricted": newly_restricted,
        "newly_relaxed": newly_relaxed,
        "changes": changed,
        "new_flow_events": new_report["flow_events"],
    }


def format_simulation_report(report: dict[str, Any]) -> str:
    """Format a single-policy simulation report for CLI output."""
    vc = report["verdict_counts"]
    lines = [
        f"Policy Simulation Report ({report['total_calls']} calls evaluated, dry-run)",
        f"  Policy : {report.get('policy_path') or '(inline)'}",
        f"  PERMIT : {vc['PERMIT']}",
        f"  APPROVE: {vc['APPROVE']}",
        f"  BLOCK  : {vc['BLOCK']}",
    ]
    if report["flow_events"]:
        lines.append(f"\nData-Flow Evidence ({len(report['flow_events'])} event(s)):")
        for fe_evt in report["flow_events"]:
            for ev in fe_evt["flow_evidence"]:
                inter = f" -> {' -> '.join(ev['intermediate_tools'])}" if ev.get("intermediate_tools") else ""
                lines.append(
                    f"  - [{fe_evt['id']}] {ev['source_tool']}:{ev['source_field']}{inter} "
                    f"--({ev['transformation']}, {ev['sensitivity']}/{ev['data_class']})--> "
                    f"{ev['outbound_tool']}:{ev['outbound_field']}"
                )
    return "\n".join(lines)


def format_diff_report(diff: dict[str, Any]) -> str:
    """Format a side-by-side policy diff report for CLI output."""
    old_vc = diff["old_policy"]["verdict_counts"]
    new_vc = diff["new_policy"]["verdict_counts"]
    lines = [
        f"Policy Diff Report ({diff['total_calls']} calls evaluated, {diff['changed_count']} verdict change(s))",
        (
            f"  Old policy ({diff['old_policy'].get('path') or 'old'}): "
            f"PERMIT={old_vc['PERMIT']} APPROVE={old_vc['APPROVE']} BLOCK={old_vc['BLOCK']}"
        ),
        (
            f"  New policy ({diff['new_policy'].get('path') or 'new'}): "
            f"PERMIT={new_vc['PERMIT']} APPROVE={new_vc['APPROVE']} BLOCK={new_vc['BLOCK']}"
        ),
        f"  Newly blocked/held : {len(diff['newly_blocked'])}",
        f"  Newly allowed      : {len(diff['newly_allowed'])}",
    ]
    if diff["newly_blocked"]:
        lines.append("\nNewly Blocked / Held Calls:")
        for item in diff["newly_blocked"]:
            lines.append(
                f"  - [{item['id']}] {item['tool_name']}: {item['old_verdict']} -> {item['new_verdict']} ({item['new_reason']})"
            )
    if diff["newly_allowed"]:
        lines.append("\nNewly Allowed Calls:")
        for item in diff["newly_allowed"]:
            lines.append(
                f"  - [{item['id']}] {item['tool_name']}: {item['old_verdict']} -> {item['new_verdict']}"
            )
    if diff["new_flow_events"]:
        lines.append(f"\nFlow Evidence ({len(diff['new_flow_events'])} event(s)):")
        for fe_evt in diff["new_flow_events"]:
            for ev in fe_evt["flow_evidence"]:
                lines.append(
                    f"  - [{fe_evt['id']}] {ev['source_tool']}:{ev['source_field']} "
                    f"--({ev['transformation']})--> {ev['outbound_tool']}:{ev['outbound_field']}"
                )
    return "\n".join(lines)
