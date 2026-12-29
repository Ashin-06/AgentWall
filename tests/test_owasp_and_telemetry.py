"""Tests for OWASP ASI01–ASI10 mappings and SIEM (CEF/JSON) + OpenTelemetry exports."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, Mock

from agentwall.owasp_asi import OWASP_ASI_DB, OWASPASIMapper
from agentwall.telemetry import (
    OTelExporter,
    SIEMExporter,
    build_otel_attributes,
    build_otlp_json_span,
    format_cef,
    format_siem_json,
)


def test_owasp_asi_all_ten_categories_mapped():
    mapper = OWASPASIMapper()
    assert len(OWASP_ASI_DB) == 10
    expected = {
        "prompt_injection": "ASI01",
        "tool_misuse": "ASI02",
        "rbac": "ASI03",
        "mcp_rug_pull": "ASI04",
        "rce": "ASI05",
        "rag_poisoning": "ASI06",
        "trust_graph": "ASI07",
        "budget_exceeded": "ASI08",
        "hitl_bypass": "ASI09",
        "exfiltration": "ASI10",
    }
    for cat, asi in expected.items():
        assert mapper.from_category(cat) == asi
        assert mapper.get_details(asi)["id"] == asi

    # Event inference checks
    assert mapper.from_event({"verdict": "BLOCK", "mitre_id": "T1059", "details": {}}) == "ASI05"
    assert mapper.from_event({"verdict": "BLOCK", "details": {"rbac": {"allowed": False}}}) == "ASI03"
    assert mapper.from_event({"verdict": "BLOCK", "details": {"rag": {"score": 0.9}}}) == "ASI06"
    assert mapper.from_event({"verdict": "BLOCK", "details": {"trust_graph": {"action": "BLOCK"}}}) == "ASI07"
    assert mapper.from_event({"verdict": "BLOCK", "details": {"budget": {"allowed": False}}}) == "ASI08"
    assert mapper.from_event({"verdict": "BLOCK", "details": {"hitl": {"requires_hitl": True}}}) == "ASI09"
    assert mapper.from_event({"verdict": "BLOCK", "details": {"honeytoken": {"triggered": True}}}) == "ASI10"


def test_siem_cef_and_json_exporters(tmp_path, monkeypatch):
    event = {
        "event_id": "evt-1",
        "session_id": "sess-1",
        "agent_id": "coding_agent",
        "tool_name": "bash",
        "verdict": "BLOCK",
        "reason": "Blocked: rm -rf / (critical)",
        "mitre_id": "T1485",
        "owasp_asi": "ASI02",
        "latency_ms": 4.25,
        "timestamp": 1700000000.0,
    }
    cef = format_cef(event)
    assert cef.startswith("CEF:0|AgentWall|AgentWall|2.1.0|ASI02|")
    assert "cs1Label=owaspAsi cs1=ASI02" in cef
    assert "cs2Label=mitreId cs2=T1485" in cef
    assert "act=BLOCK" in cef

    js = json.loads(format_siem_json(event))
    assert js["schema"] == "agentwall.siem.v1"
    assert js["owasp_asi"] == "ASI02"
    assert js["mitre_id"] == "T1485"

    sent = []

    def fake_post(url, content=None, headers=None, timeout=None):
        sent.append((url, content.decode("utf-8"), headers))
        resp = Mock()
        resp.status_code = 202
        return resp

    monkeypatch.setattr("agentwall.telemetry.httpx.post", fake_post)
    siem_file = tmp_path / "siem.cef"
    exporter = SIEMExporter(webhook_url="https://siem.corp.internal/ingest", fmt="cef", file_path=siem_file)
    assert exporter.export(event) is True
    assert siem_file.read_text(encoding="utf-8").strip().startswith("CEF:0|AgentWall|")
    assert len(sent) == 1 and sent[0][0] == "https://siem.corp.internal/ingest"


def test_otel_exporter_attributes_and_otlp_fallback(tmp_path, monkeypatch):
    event = {
        "event_id": "evt-2",
        "session_id": "sess-2",
        "agent_id": "ops_agent",
        "tool_name": "send_email",
        "verdict": "BLOCK",
        "reason": "ungrounded recipient",
        "mitre_id": "T1048",
        "owasp_asi": "ASI10",
        "latency_ms": 12.5,
    }
    attrs = build_otel_attributes(event)
    assert attrs["agentwall.verdict"] == "BLOCK"
    assert attrs["agentwall.tool"] == "send_email"
    assert attrs["agentwall.agent_id"] == "ops_agent"
    assert attrs["agentwall.mitre_id"] == "T1048"
    assert attrs["agentwall.owasp_asi"] == "ASI10"
    assert attrs["agentwall.latency_ms"] == 12.5

    otlp = build_otlp_json_span(event)
    span = otlp["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    assert span["name"] == "agentwall.evaluate:send_email"
    assert span["status"]["code"] == 2

    posted = []
    monkeypatch.setattr(
        "agentwall.telemetry.httpx.post",
        lambda url, json=None, headers=None, timeout=None: posted.append((url, json)) or Mock(status_code=200),
    )
    otel_file = tmp_path / "spans.jsonl"
    otel = OTelExporter(endpoint="http://localhost:4318/v1/traces", file_path=otel_file)
    emitted = otel.export(event)
    assert emitted is not None
    assert len(posted) == 1 and posted[0][0] == "http://localhost:4318/v1/traces"
    assert otel_file.exists() and "agentwall.owasp_asi" in otel_file.read_text(encoding="utf-8")


def test_proxy_events_include_owasp_asi_and_emit_telemetry(client, tmp_path, monkeypatch):
    client.app.state.proxy.proxy.injection.analyse = AsyncMock(return_value={"score": 0.0, "source": "test"})
    siem_path = tmp_path / "events.jsonl"
    otel_path = tmp_path / "otel.jsonl"
    monkeypatch.setenv("AGENTWALL_SIEM_FILE", str(siem_path))
    monkeypatch.setenv("AGENTWALL_SIEM_FORMAT", "json")
    monkeypatch.setenv("AGENTWALL_OTEL_FILE", str(otel_path))

    r = client.post(
        "/intercept",
        json={"session_id": "s_tel", "agent_id": "vscode_copilot", "call_id": "c1",
              "tool_name": "bash", "arguments": {"command": "rm -rf /"}},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "BLOCK"
    assert body["owasp_asi"] in ("ASI02", "ASI05")
    assert body["details"]["owasp_asi"] == body["owasp_asi"]
    assert siem_path.exists() and "owasp_asi" in siem_path.read_text(encoding="utf-8")
    assert otel_path.exists() and "agentwall.owasp_asi" in otel_path.read_text(encoding="utf-8")
