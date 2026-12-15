#  Verification Guide

Use these step-by-step proofs to verify that AgentWall is correctly protecting your environment.

## Proof 1: Natural File Observation
This proof demonstrates AgentWall's ability to attribute file-system changes to specific AI processes without any configuration.

1. **Start AgentWall**: Run `run_native.bat`.
2. **Open Dashboard**: Go to `http://localhost:8000`.
3. **Trigger Event**: Open VS Code, Cursor, or Windsurf. Create a new file or save an existing one.
4. **Verification**: Look at the "Live Violations" or "Sessions" feed on the dashboard. You should see a `file_modify` event with the IDE name (e.g., `VS_Code_Copilot`) automatically tagged.

---

## Proof 2: a dangerous call is blocked

Start the server with `AGENTWALL_API_KEYS=demo=<your key>`, then:

```bash
curl -s http://localhost:8000/intercept -H "X-AgentWall-Key: <your key>" -H "content-type: application/json" \
  -d '{"tool_name": "bash", "arguments": {"command": "rm -rf /"}}'
```

The answer has `"verdict": "BLOCK"`, and the dashboard shows the call under Violations. Through the gateway
(`/v1/chat/completions`, `/v1/messages`) the same call in a model's answer becomes a 403.

## Proof 3: the audit log shows tampering

`GET /api/audit/verify` (admin login) returns `"ok": true`. With the server stopped, change any field of a
row in the database and run `python -m agentwall.audit.chain agentwall_v2.duckdb` with the same
`AGENTWALL_HMAC_KEY`: it names the first broken entry. `tests/test_audit_chain.py` does this for every field.
