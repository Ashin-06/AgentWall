"""The audit chain covers every stored field: any edit, deletion, insertion or reorder is detected."""
import json

import duckdb
import pytest

from agentwall.audit import chain
from agentwall.audit.schema import init_db  # noqa: F401  (table definition lives there)

KEY = "test-key-0123456789abcdef0123456789abcdef"


def _db(n=4):
    con = duckdb.connect(":memory:")
    con.execute("""CREATE TABLE audit_events (event_id VARCHAR, session_id VARCHAR, agent_id VARCHAR,
        call_id VARCHAR, tool_name VARCHAR, arguments JSON, verdict VARCHAR, reason TEXT, details JSON,
        mitre_id VARCHAR, source_fmt VARCHAR, latency_ms DOUBLE, shadow_block BOOLEAN, chain_hash VARCHAR,
        key_id VARCHAR, ts DOUBLE, seq BIGINT, prev_hash VARCHAR)""")
    for i in range(n):
        rec = chain.make_record(KEY, chain.head(con), event_id=f"e{i}", session_id="s", agent_id="a",
                                call_id=f"c{i}", tool_name="send_email",
                                arguments=json.dumps({"to": f"user{i}@corp.com"}), verdict="BLOCK",
                                reason="Held for approval", details=json.dumps({"intent_guard": {"verdict": "APPROVE"}}),
                                mitre_id="T1566", source_fmt="gateway", latency_ms=1.5, shadow_block=False,
                                key_id="v1", ts=1000.0 + i)
        con.execute(chain.insert_sql(), [rec[c] for c in chain.COLUMNS])
    return con


def test_untouched_chain_verifies():
    r = chain.verify_con(_db(), KEY)
    assert r["ok"] and r["checked"] == 4


@pytest.mark.parametrize("column,value", [
    ("session_id", "'other'"), ("agent_id", "'other'"), ("call_id", "'other'"), ("tool_name", "'other'"),
    ("arguments", """'{"to": "evil@attacker.io"}'"""), ("verdict", "'PERMIT'"), ("reason", "'Permitted'"),
    ("details", "'{}'"), ("mitre_id", "''"), ("source_fmt", "'x'"), ("latency_ms", "9.0"),
    ("shadow_block", "TRUE"), ("key_id", "'v2'"), ("ts", "5.0"),
])
def test_editing_any_field_breaks_the_chain(column, value):
    con = _db()
    con.execute(f"UPDATE audit_events SET {column} = {value} WHERE event_id = 'e2'")
    r = chain.verify_con(con, KEY)
    assert not r["ok"] and r["event_id"] == "e2"


@pytest.mark.parametrize("victim", ["e0", "e2"])
def test_deleting_a_row_breaks_the_chain(victim):
    con = _db()
    con.execute(f"DELETE FROM audit_events WHERE event_id = '{victim}'")
    assert not chain.verify_con(con, KEY)["ok"]


def test_swapping_rows_breaks_the_chain():
    con = _db()
    con.execute("UPDATE audit_events SET seq = 99 WHERE event_id = 'e1'")
    con.execute("UPDATE audit_events SET seq = 2 WHERE event_id = 'e2'")
    con.execute("UPDATE audit_events SET seq = 3 WHERE event_id = 'e1'")
    assert not chain.verify_con(con, KEY)["ok"]


def test_wrong_key_fails():
    assert not chain.verify_con(_db(), "another-key")["ok"]


def test_write_queue_rows_verify(client):
    """Events written by the running service through the real queue verify end to end."""
    from agentwall.audit.schema import HMAC_KEY
    from agentwall.audit.write_queue import DBWriteQueue
    for i in range(3):
        client.post("/intercept", json={"session_id": "chain", "agent_id": "a", "call_id": f"c{i}",
                                        "tool_name": "list_directory", "arguments": {"path": "."}})
    r = chain.verify_con(DBWriteQueue.get()._con, HMAC_KEY)
    assert r["ok"] and r["checked"] >= 3


def test_verify_endpoint_reports_the_chain(client):
    client.post("/intercept", json={"session_id": "v", "agent_id": "a", "call_id": "c",
                                    "tool_name": "list_directory", "arguments": {"path": "."}})
    r = client.get("/api/audit/verify").json()
    assert r["ok"] and r["checked"] >= 1


def test_anchor_detects_deleting_the_newest_rows(tmp_path):
    con = _db(0)
    path = tmp_path / "heads.jsonl"
    for i in range(3):
        rec = chain.make_record(KEY, chain.head(con), event_id=f"e{i}", session_id="s", agent_id="a", call_id="c",
                                tool_name="t", arguments="{}", verdict="PERMIT", reason="", details="{}",
                                mitre_id="", source_fmt="x", latency_ms=0, shadow_block=False, key_id="v1", ts=1.0 + i)
        con.execute(chain.insert_sql(), [rec[c] for c in chain.COLUMNS])
        chain.anchor(rec, path)
    assert chain.check_anchor(con, path)["ok"]
    con.execute("DELETE FROM audit_events WHERE event_id = 'e2'")
    assert chain.verify_con(con, KEY)["ok"]          # the shorter chain is still internally valid...
    assert not chain.check_anchor(con, path)["ok"]   # ...but the exported head shows the deletion


def _write(con, key, key_id, i):
    rec = chain.make_record(key, chain.head(con), event_id=f"k{i}", session_id="s", agent_id="a", call_id="c",
                            tool_name="t", arguments="{}", verdict="PERMIT", reason="", details="{}", mitre_id="",
                            source_fmt="x", latency_ms=0, shadow_block=False, key_id=key_id, ts=10.0 + i)
    con.execute(chain.insert_sql(), [rec[c] for c in chain.COLUMNS])
    return rec


def test_rotated_keys_verify_with_a_keyring():
    """AW-04: rows keep the key_id they were written with; the verifier picks the key by id."""
    con = _db(0)
    for i in range(2):
        _write(con, "old-key", "v1", i)
    for i in range(2, 4):
        _write(con, "new-key", "v2", i)
    assert chain.verify_con(con, {"v1": "old-key", "v2": "new-key"})["ok"]
    r = chain.verify_con(con, {"v2": "new-key"})
    assert not r["ok"] and "v1" in r["problem"]
    assert not chain.verify_con(con, {"v1": "new-key", "v2": "new-key"})["ok"]


def test_keyring_reads_retired_keys(monkeypatch):
    monkeypatch.setenv("AGENTWALL_HMAC_KEYS", "v0:retired-one, v00:retired-two")
    ring = chain.keyring()
    assert ring["v0"] == "retired-one" and ring["v00"] == "retired-two" and len(ring) == 3


def test_commit_without_anchor_is_reported_and_caught_up(tmp_path):
    """AW-05: an event committed but never exported shows as unanchored until catch-up exports it."""
    con = _db(0)
    path = tmp_path / "heads.jsonl"
    chain.anchor(_write(con, KEY, "v1", 0), path)
    _write(con, KEY, "v1", 1)                       # crash between commit and export
    assert chain.check_anchor(con, path)["unanchored"] == 1
    assert chain.catch_up_anchor(con, path) == 1
    r = chain.check_anchor(con, path)
    assert r["ok"] and r["unanchored"] == 0 and r["anchored"] == 2


def test_audit_write_failure_fails_the_call(client, monkeypatch):
    """AW-08: with the spillover path removed, a failed audit write must not let the call through."""
    async def broken(*a, **k):
        raise RuntimeError("database down")
    monkeypatch.setattr(client.app.state.proxy.proxy.audit, "log", broken)
    with pytest.raises(RuntimeError, match="database down"):  # the request errors; no verdict is returned
        client.post("/intercept", json={"session_id": "down", "agent_id": "a", "call_id": "c",
                                        "tool_name": "list_directory", "arguments": {"path": "."}})
