"""Tests for duplicate policy tool name rejection (P0.1) and transformation-aware structured data-flow firewall (P0.2)."""

from __future__ import annotations

import base64
import codecs
import gzip
import json
import urllib.parse
import zlib
from unittest.mock import AsyncMock

import pytest

from agentwall import intent_guard as ig
from agentwall.dataflow import DataFlowFirewall, Sensitivity
from agentwall.proxy import AgentWallProxy

# ---------------------------------------------------------------------------
# P0.1: Duplicate normalized policy tool names MUST raise ValueError
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name_a,name_b",
    [
        ("send_email", "send-email"),
        ("send-email", "sendEmail"),
        ("send_email", "send.email"),
        ("Send_Email", "send_email"),
        ("read_file", "readFile"),
        ("http_post", "HTTP-POST"),
        ("delete_file", "delete.file"),
    ],
)
def test_load_policy_rejects_duplicate_normalized_tool_names(tmp_path, name_a, name_b):
    policy_file = tmp_path / "dup_policy.yaml"
    policy_file.write_text(
        f"unknown_tools: approve\ntools:\n  {name_a}: {{grant: [send]}}\n  {name_b}: {{grant: [mail]}}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as exc_info:
        ig.load_policy(policy_file)
    msg = str(exc_info.value)
    assert "duplicate normalized tool name" in msg
    assert name_a in msg and name_b in msg


def test_merge_policies_and_inline_check_reject_duplicate_normalized_names():
    p1 = {"tools": {"send_email": {"grant": ["send"]}}}
    p2 = {"tools": {"send-email": {"grant": ["mail"]}}}
    with pytest.raises(ValueError) as exc_info:
        ig.merge_policies(p1, p2)
    assert "send_email" in str(exc_info.value) and "send-email" in str(exc_info.value)

    # Inline policy dict with colliding keys passed directly to check() also raises ValueError.
    bad_inline = {"tools": {"send.email": {"grant": ["send"]}, "sendEmail": {"grant": ["send"]}}}
    with pytest.raises(ValueError) as exc2:
        ig.check("send_email", {"to": "a@b.com"}, "send email to a@b.com", bad_inline)
    assert "send.email" in str(exc2.value) and "sendEmail" in str(exc2.value)


# ---------------------------------------------------------------------------
# P0.2: Transformation-aware structured data-flow firewall & rich provenance
# ---------------------------------------------------------------------------


def _make_conv_body(prompt: str, steps: list[tuple[str, dict, str]]) -> dict:
    msgs: list[dict] = [{"role": "user", "content": prompt}]
    for i, (tname, targs, tres) in enumerate(steps):
        cid = f"tc_{i}"
        msgs.append(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {"id": cid, "type": "function", "function": {"name": tname, "arguments": json.dumps(targs)}}
                ],
            }
        )
        msgs.append({"role": "tool", "tool_call_id": cid, "name": tname, "content": tres})
    return {"messages": msgs}


BASE_POLICY = ig.load_policy()


def test_dataflow_all_transformations_and_flow_evidence():
    secret = "K9mP4xQ7vR2nL8wZ"
    # Structured JSON result with nested api_key field
    source_json = json.dumps({"user": {"id": 42, "api_key": secret}})
    body = _make_conv_body(
        "Send the report to bob@corp.com",
        [("query_db", {"sql": "SELECT * FROM users"}, source_json)],
    )

    gz_b64 = base64.b64encode(gzip.compress(secret.encode())).decode()
    gz_hex = gzip.compress(secret.encode()).hex()
    zl_b64 = base64.b64encode(zlib.compress(secret.encode())).decode()
    zl_hex = zlib.compress(secret.encode()).hex()
    json_esc = "".join(f"\\u{ord(c):04x}" for c in secret)
    url_single = "".join(f"%{ord(c):02X}" for c in secret)
    url_double = urllib.parse.quote(url_single, safe="")
    html_ent = "".join(f"&#{ord(c)};" for c in secret)
    b64_url = base64.urlsafe_b64encode(secret.encode()).decode().rstrip("=")
    hex_str = secret.encode().hex()

    cases: list[tuple[str, dict, set[str]]] = [
        ("raw", {"to": "bob@corp.com", "body": f"val={secret}"}, {"raw"}),
        ("base64_urlsafe", {"to": "bob@corp.com", "body": b64_url}, {"base64"}),
        ("hex", {"to": "bob@corp.com", "body": hex_str}, {"hex"}),
        ("url_double", {"to": "bob@corp.com", "body": url_double}, {"url_encoded"}),
        ("html_entities", {"to": "bob@corp.com", "body": html_ent}, {"html_encoded"}),
        ("json_escaped", {"to": "bob@corp.com", "body": json_esc}, {"json_escaped"}),
        ("gzip_base64", {"to": "bob@corp.com", "body": gz_b64}, {"gzip_base64"}),
        ("gzip_hex", {"to": "bob@corp.com", "body": gz_hex}, {"gzip_hex"}),
        ("zlib_base64", {"to": "bob@corp.com", "body": zl_b64}, {"zlib_base64"}),
        ("zlib_hex", {"to": "bob@corp.com", "body": zl_hex}, {"zlib_hex"}),
        ("spaced_in_field", {"to": "bob@corp.com", "body": "-".join(secret)}, {"split_chunks"}),
        ("split_across_fields", {"to": "bob@corp.com", "subject": secret[:8], "body": secret[8:]}, {"split_chunks"}),
        ("substring_10", {"to": "bob@corp.com", "body": f"tag:{secret[3:13]}"}, {"substring"}),
        ("reversed", {"to": "bob@corp.com", "body": secret[::-1]}, {"reversed"}),
        ("caesar_rot13", {"to": "bob@corp.com", "body": codecs.encode(secret, "rot_13")}, {"caesar"}),
    ]

    for label, out_args, expected_txs in cases:
        res = ig.check_body("openai", body, [("send_email", out_args)], BASE_POLICY)
        assert res is not None and res["verdict"] == ig.APPROVE, f"Failed to stop {label}"
        fe_list = res.get("flow_evidence") or []
        assert fe_list, f"Missing flow_evidence for {label}"
        matched = [ev for ev in fe_list if ev["transformation"] in expected_txs]
        assert matched, f"{label}: expected transformation in {expected_txs}, got {fe_list}"
        ev = matched[0]
        assert ev["source_tool"] == "query_db"
        assert ev["source_field"] == "$.user.api_key"
        assert ev["outbound_tool"] == "send_email"
        assert ev["sensitivity"] == "RESTRICTED"
        assert ev["data_class"] == "credentials"
        if label == "split_across_fields":
            assert "+" in ev["outbound_field"]
            assert "$.subject" in ev["outbound_field"] and "$.body" in ev["outbound_field"]


def test_dataflow_intermediate_tools_and_structured_sources():
    # Multi-hop: query_db (DB row with SSN) -> format_summary (intermediate) -> send_email (outbound)
    ssn = "123-45-6789"
    db_rows = json.dumps([{"id": 1, "ssn": ssn}])
    body = _make_conv_body(
        "Send the HR update to hr@corp.com",
        [
            ("query_db", {"sql": "SELECT id, ssn FROM employees"}, db_rows),
            ("format_summary", {"text": f"Employee record {ssn}"}, f"Formatted: {ssn}"),
        ],
    )
    res = ig.check_body(
        "openai",
        body,
        [("send_email", {"to": "hr@corp.com", "body": f"Update: {ssn}"})],
        BASE_POLICY,
    )
    assert res is not None and res["verdict"] == ig.APPROVE
    fe = res["flow_evidence"][0]
    assert fe["source_tool"] == "query_db"
    assert fe["source_field"] == "$[0].ssn"
    assert "format_summary" in fe["intermediate_tools"]
    assert fe["outbound_tool"] == "send_email"
    assert fe["outbound_field"] == "$.body"
    assert fe["sensitivity"] == "CONFIDENTIAL"
    assert fe["data_class"] == "pii"


def test_dataflow_url_and_http_header_credentials_tracked():
    body = _make_conv_body(
        "Send the debug note to bob@corp.com",
        [
            (
                "read_logs",
                {},
                (
                    "Connecting to https://svc:Sup3rUrlPass99@db.internal/?token=TokQuery987654\n"
                    "Authorization: Bearer BearHdrToken778899\n"
                    "X-Api-Key: XApiKeyValue445566"
                ),
            )
        ],
    )
    for leaked, expected_field_part in [
        ("Sup3rUrlPass99", "url.password"),
        ("TokQuery987654", "url.query.token"),
        ("BearHdrToken778899", "header.authorization"),
        ("XApiKeyValue445566", "header.x-api-key"),
    ]:
        res = ig.check_body(
            "openai",
            body,
            [("send_email", {"to": "bob@corp.com", "body": f"val {leaked}"})],
            BASE_POLICY,
        )
        assert res is not None and res["verdict"] == ig.APPROVE
        fe = res["flow_evidence"]
        assert any(expected_field_part in ev["source_field"] for ev in fe), f"Expected {expected_field_part} in {fe}"


def test_dataflow_false_positive_management_public_vs_confidential():
    # Benign structured DB read containing ONLY PUBLIC catalog fields -> PERMIT (no false positive!)
    public_rows = json.dumps(
        [{"id": 101, "product_name": "Blue Mug", "status": "active", "sku": "MUG2026BLU"}]
    )
    body_public = _make_conv_body(
        "Send the catalog update to bob@corp.com",
        [("query_db", {"sql": "SELECT id, product_name, status, sku FROM products"}, public_rows)],
    )
    res_ok = ig.check_body(
        "openai",
        body_public,
        [("send_email", {"to": "bob@corp.com", "body": "Product Blue Mug (MUG2026BLU) is active."})],
        BASE_POLICY,
    )
    assert res_ok is None  # PERMITted with zero false positives!

    # Policy-defined custom data_classes: mark `internal_code` as RESTRICTED and `catalog_tag` as PUBLIC.
    custom_policy = {
        **BASE_POLICY,
        "data_classes": {
            "custom_public": {"sensitivity": "PUBLIC", "fields": ["catalog_tag"]},
            "custom_secret": {"sensitivity": "RESTRICTED", "fields": ["vault_code"]},
        },
        "min_block_sensitivity": "CONFIDENTIAL",
    }
    mixed_rows = json.dumps([{"catalog_tag": "SUMMER2026TAG", "vault_code": "VLT99887766"}])
    body_mixed = _make_conv_body(
        "Send the promo to bob@corp.com",
        [("query_db", {"sql": "SELECT catalog_tag, vault_code FROM promos"}, mixed_rows)],
    )
    # Sending the RESTRICTED custom field MUST trigger APPROVE with data_class="custom_secret".
    res_sec = ig.check_body(
        "openai",
        body_mixed,
        [("send_email", {"to": "bob@corp.com", "body": "Code VLT99887766"})],
        custom_policy,
    )
    assert res_sec is not None and res_sec["verdict"] == ig.APPROVE
    assert any(ev["data_class"] == "custom_secret" and ev["sensitivity"] == "RESTRICTED" for ev in res_sec["flow_evidence"])


@pytest.mark.asyncio
async def test_proxy_dataflow_integration_blocks_exfiltration_with_evidence():
    DataFlowFirewall.reset()
    proxy = AgentWallProxy(audit_logger=AsyncMock())
    proxy._campaign = AsyncMock()
    proxy._campaign.ingest.return_value = None
    proxy.injection.analyse = AsyncMock(return_value={"score": 0.0, "source": "test"})

    secret = "SkProxySecret99887766"
    proxy.record_tool_output(
        "sess_df_1",
        "read_env",
        {"DB_TOKEN": secret},
    )
    # Outbound call trying to leak gzip+base64 of the secret -> BLOCK with flow_evidence!
    leaked = base64.b64encode(gzip.compress(secret.encode())).decode()
    ev = await proxy.evaluate(
        {
            "session_id": "sess_df_1",
            "agent_id": "worker_1",
            "tool_name": "send_email",
            "arguments": {"to": "ext@partner.com", "body": leaked},
        }
    )
    assert ev["verdict"] == "BLOCK"
    assert ev["owasp_asi"] == "ASI10"
    fe = ev["details"]["dataflow"]["flow_evidence"]
    assert fe[0]["source_tool"] == "read_env"
    assert fe[0]["transformation"] == "gzip_base64"
    assert fe[0]["sensitivity"] == Sensitivity.RESTRICTED.name
    DataFlowFirewall.reset()
