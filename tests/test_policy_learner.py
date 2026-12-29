"""Tests for Learn Mode (PolicyLearner, TrafficRecorder) and `agentwall policy test`."""

from __future__ import annotations

import json

import yaml

from agentwall import cli, intent_guard
from agentwall.policy_learner import (
    PolicyLearner,
    TrafficRecorder,
    load_observations_from_jsonl,
    render_policy_yaml,
    run_policy_scenarios,
)


def test_shipped_policy_scenarios_pass():
    report = run_policy_scenarios("config/policy_scenarios.yaml")
    assert report["total"] >= 15
    assert report["ok"], [r for r in report["results"] if not r["ok"]]
    assert cli.main(["policy", "test", "config/policy_scenarios.yaml"]) == 0


def test_policy_test_exits_nonzero_on_mismatch(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        yaml.safe_dump(
            {
                "scenarios": [
                    {
                        "name": "intentionally_wrong_expectation",
                        "user_prompt": "Summarize my notes",
                        "tool_name": "send_email",
                        "arguments": {"to": "alice@corp.com", "body": "hi"},
                        "expect": "PERMIT",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["policy", "test", str(bad)]) == 1


def test_policy_learner_synthesizes_valid_least_privilege_policy(tmp_path):
    trace = tmp_path / "trace.jsonl"
    rec = TrafficRecorder(trace)
    rec.record("list_files", {"dir": "/workspace"})
    rec.record("read_file", {"path": ".env"})
    rec.record("send_email", {"to": "alice@corp.com", "body": "Q3 summary"})
    rec.record("write_file", {"path": "/workspace/app.py", "content": "print(1)"})
    rec.record("write_file", {"path": "/etc/passwd", "content": "bad"}, verdict="BLOCK")
    rec.record("http_get", {"url": "https://docs.example.org/api"})
    rec.record("delete_file", {"path": "/tmp/scratch.txt"})

    obs = load_observations_from_jsonl(trace)
    learner = PolicyLearner(obs)
    policy, summary = learner.synthesize()

    assert "list_files" in summary["read_only_tools"]
    assert "send_email" in policy["tools"]
    assert "send" in policy["tools"]["send_email"]["grant"]
    assert "to" in policy["tools"]["send_email"]["sinks"]
    assert "write_file" in policy["tools"]
    assert policy["tools"]["write_file"]["scan"] is False
    assert "/workspace" in policy["tools"]["write_file"]["allowed_roots"]
    assert "/etc" not in policy["allowed_roots"]
    assert "read_file" in policy["secret_sources"]
    assert "alice@corp.com" in policy["allow"]

    rendered = render_policy_yaml(policy, summary)
    out = tmp_path / "candidate_policy.yaml"
    assert cli.main(["learn", "--jsonl", str(trace), "--output", str(out)]) == 0
    assert out.exists()
    assert rendered.startswith("# Candidate least-privilege intent_policy.yaml")

    # Generated policy must load cleanly via intent_guard.load_policy()!
    loaded = intent_guard.load_policy(str(out))
    assert not loaded.get("off")
    assert intent_guard.tool_key("send_email") in loaded["tools"]


def test_policy_learn_from_duckdb(tmp_path):
    import duckdb

    db_path = tmp_path / "audit.duckdb"
    con = duckdb.connect(str(db_path))
    con.execute(
        "CREATE TABLE audit_events (tool_name VARCHAR, arguments JSON, verdict VARCHAR, session_id VARCHAR, agent_id VARCHAR, ts DOUBLE)"
    )
    con.execute(
        "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?)",
        ("send_message", json.dumps({"channel": "#ops", "text": "deploy ok"}), "PERMIT", "s1", "bot", 1.0),
    )
    con.execute(
        "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?)",
        ("get_secret", json.dumps({"name": "STRIPE_KEY"}), "PERMIT", "s1", "bot", 2.0),
    )
    con.close()

    out = tmp_path / "from_db.yaml"
    rc = cli.main(["policy", "learn", "--db", str(db_path), "-o", str(out)])
    assert rc == 0
    loaded = intent_guard.load_policy(str(out))
    assert intent_guard.tool_key("send_message") in loaded["tools"]
    assert intent_guard.tool_key("get_secret") in loaded["secret_sources"]
