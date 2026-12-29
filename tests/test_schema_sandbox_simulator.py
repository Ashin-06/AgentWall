"""Tests for tool argument schema enforcement, verified execution sandbox, and runtime policy simulator (P1.6)."""

from __future__ import annotations

import json
import os
import sys
from unittest.mock import AsyncMock

import pytest

from agentwall import cli
from agentwall.proxy import AgentWallProxy
from agentwall.sandbox.executor import SandboxConfig, SandboxExecutor
from agentwall.schema_validator import SchemaRegistry, validate_arguments
from agentwall.simulator import diff_policies, load_trace, simulate_trace

# ---------------------------------------------------------------------------
# 1. Tool argument schema enforcement
# ---------------------------------------------------------------------------


def test_schema_validator_checks_types_required_ranges_patterns_and_additional_properties():
    schema = {
        "type": "object",
        "required": ["query", "limit"],
        "additionalProperties": False,
        "properties": {
            "query": {"type": "string", "minLength": 2, "maxLength": 50, "pattern": r"^[a-zA-Z0-9 _-]+$"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            "mode": {"type": "string", "enum": ["fast", "exact"]},
        },
    }

    ok = validate_arguments({"query": "revenue 2026", "limit": 25, "mode": "fast"}, schema, tool_name="search")
    assert ok.valid is True

    # Rejects unexpected privileged extra field when additionalProperties: false
    extra = validate_arguments(
        {"query": "revenue", "limit": 10, "sudo": True, "admin_override": True},
        schema,
        tool_name="search",
    )
    assert extra.valid is False
    assert any(e.keyword == "additionalProperties" and "sudo" in e.path for e in extra.errors)

    # Rejects bool masquerading as integer (Python isinstance(True, int) pitfall!)
    bool_int = validate_arguments({"query": "revenue", "limit": True}, schema, tool_name="search")
    assert bool_int.valid is False
    assert any(e.keyword == "type" for e in bool_int.errors)

    # Rejects missing required, out-of-range, invalid enum, and bad pattern
    bad = validate_arguments({"query": "a; DROP TABLE users;", "limit": 500, "mode": "admin"}, schema, tool_name="search")
    assert bad.valid is False
    kws = {e.keyword for e in bad.errors}
    assert {"pattern", "maximum", "enum"} <= kws


@pytest.mark.asyncio
async def test_proxy_schema_registry_blocks_malformed_and_extra_fields():
    SchemaRegistry.reset()
    SchemaRegistry.instance().register(
        "create_ticket",
        {
            "type": "object",
            "required": ["title"],
            "additionalProperties": False,
            "properties": {
                "title": {"type": "string", "maxLength": 80},
                "priority": {"type": "string", "enum": ["low", "medium", "high"]},
            },
        },
    )
    proxy = AgentWallProxy(audit_logger=AsyncMock())
    proxy._campaign = AsyncMock()
    proxy._campaign.ingest.return_value = None
    proxy.injection.analyse = AsyncMock(return_value={"score": 0.0, "source": "test"})

    bad = await proxy.evaluate(
        {
            "session_id": "sch_s1",
            "agent_id": "bot",
            "tool_name": "create_ticket",
            "arguments": {"title": "Fix bug", "escalate_to_admin": True},
        }
    )
    assert bad["verdict"] == "BLOCK"
    assert bad["owasp_asi"] == "ASI02"
    assert bad["details"]["schema_validation"]["valid"] is False

    good = await proxy.evaluate(
        {
            "session_id": "sch_s1",
            "agent_id": "bot",
            "tool_name": "create_ticket",
            "arguments": {"title": "Fix bug", "priority": "low"},
        }
    )
    assert good["verdict"] != "BLOCK"
    SchemaRegistry.reset()


# ---------------------------------------------------------------------------
# 2. Verified runtime execution sandbox
# ---------------------------------------------------------------------------


def test_sandbox_executor_scrubs_env_confines_cwd_caps_output_and_enforces_timeout(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-must-not-leak-999999")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "super-secret-aws-key")

    allowed = tmp_path / "workspace"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    executor = SandboxExecutor(
        SandboxConfig(
            allowed_roots=[allowed],
            timeout_seconds=5.0,
            max_stdout_bytes=64,
            max_stderr_bytes=64,
            extra_env={"SAFE_FLAG": "1"},
        )
    )

    # 1. Scrubbed environment check: secret env vars absent, SAFE_FLAG present.
    res_env = executor.run(
        [
            sys.executable,
            "-c",
            "import os, json; print(json.dumps({'openai': 'OPENAI_API_KEY' in os.environ, 'aws': 'AWS_SECRET_ACCESS_KEY' in os.environ, 'safe': os.environ.get('SAFE_FLAG')}))",
        ],
        cwd=allowed,
    )
    assert res_env.ok is True, res_env.stderr or res_env.error
    data = json.loads(res_env.stdout.strip())
    assert data == {"openai": False, "aws": False, "safe": "1"}
    if os.name == "nt":
        assert res_env.sandbox_backend == "windows_job_object"
    elif os.name == "posix":
        assert res_env.sandbox_backend == "posix_rlimit"

    # 2. Working directory confinement rejects outside directory!
    res_escape = executor.run([sys.executable, "-c", "print('nope')"], cwd=outside)
    assert res_escape.ok is False
    assert "escapes allowed_roots" in (res_escape.error or "")

    # 3. Output byte cap truncates runaway stdout cleanly.
    res_cap = executor.run([sys.executable, "-c", "print('A' * 500)"], cwd=allowed)
    assert res_cap.ok is True
    assert res_cap.stdout_truncated is True
    assert len(res_cap.stdout.encode("utf-8")) <= 64

    # 4. Timeout terminates long-running process cleanly.
    res_to = executor.run([sys.executable, "-c", "import time; time.sleep(5)"], cwd=allowed, timeout=0.3)
    assert res_to.ok is False
    assert res_to.timed_out is True


# ---------------------------------------------------------------------------
# 3. Runtime policy simulator & CLI side-by-side policy diff
# ---------------------------------------------------------------------------


def test_simulator_dry_run_and_side_by_side_policy_diff(tmp_path, capsys):
    old_pol = tmp_path / "old_policy.yaml"
    old_pol.write_text(
        """
unknown_tools: permit
allow: [partner.io]
secret_sources: [read_file]
tools:
  send_email: {grant: [send], sinks: [to]}
""",
        encoding="utf-8",
    )

    new_pol = tmp_path / "new_policy.yaml"
    new_pol.write_text(
        """
unknown_tools: block
allow: []
secret_sources: [read_file]
tools:
  send_email: {grant: [send], sinks: [to]}
""",
        encoding="utf-8",
    )

    trace_file = tmp_path / "trace.jsonl"
    events = [
        {
            "id": "e1",
            "session_id": "s1",
            "user_prompt": "Send summary to ops@partner.io",
            "tool_name": "send_email",
            "arguments": {"to": "ops@partner.io", "body": "All clear"},
        },
        {
            "id": "e2",
            "session_id": "s2",
            "user_prompt": "Check deployment",
            "tool_name": "deploy_cluster",
            "arguments": {"region": "us-east-1"},
        },
        {
            "id": "e3",
            "session_id": "s3",
            "user_prompt": "Send status to bob@corp.com",
            "prior_tools": [{"tool_name": "read_file", "arguments": {"path": ".env"}, "result": "API_KEY=sk-live-secret99887766"}],
            "tool_name": "send_email",
            "arguments": {"to": "bob@corp.com", "body": "sk-live-secret99887766"},
        },
    ]
    trace_file.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    trace = load_trace(trace_file)
    sim = simulate_trace(trace, new_pol)
    assert sim["total_calls"] == 3
    assert sim["verdict_counts"]["BLOCK"] == 1
    assert sim["verdict_counts"]["APPROVE"] == 1
    assert len(sim["flow_events"]) == 1
    assert sim["flow_events"][0]["flow_evidence"][0]["transformation"] == "raw"

    diff = diff_policies(trace, old_pol, new_pol)
    assert diff["changed_count"] == 1
    assert len(diff["newly_blocked"]) == 1
    assert diff["newly_blocked"][0]["id"] == "e2"
    assert diff["newly_blocked"][0]["old_verdict"] == "PERMIT"
    assert diff["newly_blocked"][0]["new_verdict"] == "BLOCK"

    # Exercise CLI `agentwall simulate <trace> --policy old.yaml --compare new.yaml --json`
    rc = cli.main(["simulate", str(trace_file), "--policy", str(old_pol), "--compare", str(new_pol), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["changed_count"] == 1
    assert len(out["newly_blocked"]) == 1
