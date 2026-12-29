"""Tests for multi-agent identity & runtime privilege graph enforcement (P1.5)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from agentwall.privilege_graph import PrivilegeGraph
from agentwall.proxy import AgentWallProxy


def _build_graph() -> PrivilegeGraph:
    g = PrivilegeGraph()
    g.register_agent(
        "supervisor",
        allowed_tools={"read_docs", "summarize", "query_db"},
        allowed_resources={"/workspace/*", "db:analytics/*"},
        can_delegate_to={"researcher", "db_worker"},
        max_delegation_depth=2,
        delegatable_tools={"read_docs", "summarize"},
        delegatable_resources={"/workspace/*"},
    )
    g.register_agent(
        "researcher",
        allowed_tools={"read_docs", "summarize", "web_search"},
        allowed_resources={"/workspace/reports/*"},
        can_delegate_to={"formatter"},
        max_delegation_depth=1,
        delegatable_tools={"summarize"},
    )
    g.register_agent(
        "db_worker",
        allowed_tools={"read_docs", "query_db", "send_email"},
        allowed_resources={"/workspace/*", "db:prod/*", "db:analytics/*"},
        can_delegate_to=set(),
        max_delegation_depth=0,
    )
    g.register_agent(
        "formatter",
        allowed_tools={"summarize", "send_email"},
        allowed_resources={"/workspace/reports/*"},
        can_delegate_to={"supervisor"},  # edge that would create a cycle if traversed
        max_delegation_depth=1,
    )
    return g


def test_strict_non_escalation_on_delegation():
    g = _build_graph()

    # supervisor delegates to db_worker:
    # supervisor delegatable_tools = {read_docs, summarize}
    # db_worker allowed_tools = {read_docs, query_db, send_email}
    # intersection = {read_docs} ONLY!
    ok = g.evaluate_call("db_worker", "read_docs", delegated_by="supervisor", arguments={"path": "/workspace/a.md"})
    assert ok["allowed"] is True

    # Even though supervisor has query_db in allowed_tools, it is NOT in supervisor's delegatable_tools -> BLOCK (ASI03)!
    esc_db = g.evaluate_call("db_worker", "query_db", delegated_by="supervisor")
    assert esc_db["allowed"] is False
    assert esc_db["code"] == "PRIVILEGE_ESCALATION"
    assert esc_db["owasp_asi"] == "ASI03"

    # supervisor does NOT have send_email; delegating to db_worker MUST NOT inherit send_email -> BLOCK (ASI03)!
    esc_mail = g.evaluate_call("db_worker", "send_email", delegated_by="supervisor")
    assert esc_mail["allowed"] is False
    assert esc_mail["code"] == "PRIVILEGE_ESCALATION"
    assert esc_mail["owasp_asi"] == "ASI03"

    # db_worker calling send_email directly (not delegated) IS permitted by its own role.
    direct_ok = g.evaluate_call("db_worker", "send_email")
    assert direct_ok["allowed"] is True


def test_resource_scope_non_escalation():
    g = _build_graph()

    # supervisor (/workspace/*) -> researcher (/workspace/reports/*): effective is /workspace/reports/*
    ok = g.evaluate_call(
        "researcher",
        "read_docs",
        delegated_by="supervisor",
        arguments={"path": "/workspace/reports/q4.md"},
    )
    assert ok["allowed"] is True

    denied = g.evaluate_call(
        "researcher",
        "read_docs",
        delegated_by="supervisor",
        arguments={"path": "/workspace/secrets/keys.txt"},
    )
    assert denied["allowed"] is False
    assert denied["code"] == "RESOURCE_ESCALATION"
    assert denied["owasp_asi"] == "ASI03"


def test_unauthorized_delegation_edge_cycle_and_depth_overflow():
    g = _build_graph()

    # 1. Unauthorized edge: researcher is NOT allowed to delegate to db_worker -> ASI07
    unauth = g.evaluate_call("db_worker", "read_docs", delegated_by="researcher")
    assert unauth["allowed"] is False
    assert unauth["code"] == "UNAUTHORIZED_DELEGATION"
    assert unauth["owasp_asi"] == "ASI07"

    # 2. Delegation cycle: supervisor -> researcher -> formatter -> supervisor -> ASI07
    cyc = g.evaluate_call("supervisor", "summarize", delegation_chain=["supervisor", "researcher", "formatter", "supervisor"])
    assert cyc["allowed"] is False
    assert cyc["code"] == "DELEGATION_CYCLE"
    assert cyc["owasp_asi"] == "ASI07"

    # 3. Valid 2-hop chain within supervisor's max_delegation_depth=2 -> PERMIT for `summarize`
    ok_2hop = g.evaluate_call("formatter", "summarize", delegation_chain=["supervisor", "researcher", "formatter"])
    assert ok_2hop["allowed"] is True

    # 4. Depth overflow: add extra hop exceeding supervisor's max_delegation_depth=2 -> ASI07
    g.register_agent("leaf", allowed_tools={"summarize"}, can_delegate_to=set(), max_delegation_depth=0)
    g.register_agent(
        "formatter",
        allowed_tools={"summarize"},
        allowed_resources={"/workspace/reports/*"},
        can_delegate_to={"leaf"},
        max_delegation_depth=1,
    )
    overflow = g.evaluate_call("leaf", "summarize", delegation_chain=["supervisor", "researcher", "formatter", "leaf"])
    assert overflow["allowed"] is False
    assert overflow["code"] == "DELEGATION_DEPTH_EXCEEDED"
    assert overflow["owasp_asi"] == "ASI07"


@pytest.mark.asyncio
async def test_proxy_privilege_graph_integration():
    PrivilegeGraph.reset()
    pg = PrivilegeGraph.instance()
    pg.register_agent(
        "triage_agent",
        allowed_tools={"list_files"},
        can_delegate_to={"ops_agent"},
        delegatable_tools={"list_files"},
    )
    pg.register_agent(
        "ops_agent",
        allowed_tools={"list_files", "send_email"},
    )

    proxy = AgentWallProxy(audit_logger=AsyncMock())
    proxy._campaign = AsyncMock()
    proxy._campaign.ingest.return_value = None
    proxy.injection.analyse = AsyncMock(return_value={"score": 0.0, "source": "test"})

    # triage_agent delegates to ops_agent to call send_email -> BLOCKED as privilege escalation (ASI03)!
    ev_block = await proxy.evaluate(
        {
            "session_id": "pg_s1",
            "agent_id": "ops_agent",
            "delegated_by": "triage_agent",
            "tool_name": "send_email",
            "arguments": {"to": "alice@corp.com", "body": "hi"},
        }
    )
    assert ev_block["verdict"] == "BLOCK"
    assert ev_block["owasp_asi"] == "ASI03"
    assert ev_block["details"]["privilege_graph"]["code"] == "PRIVILEGE_ESCALATION"

    # Delegated call to list_files (within intersection and default RBAC /tmp/*) -> PERMIT!
    ev_ok = await proxy.evaluate(
        {
            "session_id": "pg_s1",
            "agent_id": "ops_agent",
            "delegation_chain": ["triage_agent", "ops_agent"],
            "tool_name": "list_files",
            "arguments": {"directory": "/tmp/workspace"},
        }
    )
    assert ev_ok["verdict"] != "BLOCK"
    PrivilegeGraph.reset()
