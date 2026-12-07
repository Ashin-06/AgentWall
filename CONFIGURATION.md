#  Configuration Guide

> [!CAUTION]
> **CRITICAL SECURITY WARNING**: The default administrator password is `admin`. This MUST be changed in your `.env` file before any live deployment.

AgentWall configuration is handled via environment variables and a policy file.

## 1. Environment Variables (.env)
Copy `.env.example` to `.env` to customize settings:

| Variable | Description | Default |
| :--- | :--- | :--- |
| `AGENTWALL_ADMIN_PASSWORD` | Password for the SOC Dashboard | random, printed at startup |
| `AGENTWALL_UPSTREAM_KEY` | Your real AI provider API Key (OpenAI/Anthropic) | (None) |
| `AGENTWALL_UPSTREAM_URL` | Upstream routing target | `https://api.openai.com/v1/chat/completions` |
| `AGENTWALL_DB` | Path to telemetry database | `agentwall_v2.duckdb` |
| `AGENTWALL_HMAC_KEY` | Cryptographic key for log integrity | (Random) |

## 2. Security Policy (policy.yaml)
Located in `config/policy.yaml`, this file defines what actions are allowed.

### Operational Modes
- **Shadow Mode (`AGENTWALL_SHADOW_MODE=1`)**: blocks from the detectors still being tuned (injection classifier, RAG-poisoning detector, causal-chain patterns, anomaly scoring) are logged as `would_block` and let through, for baselining. Everything else is still enforced: Layer 1 policy, RBAC, rate limits, honeytoken lockdown, trust-graph delegation, human approval and the intent guard.
- **Human approval classes**: a tool whose name says it moves money, destroys data, needs privilege or touches credentials (`AGENTWALL_HITL_CLASSES`, default `financial_transfer,destructive_write,privileged,credential_access`; names are split on case and separators, so `sendPayment` counts) is held for approval. `AGENTWALL_HITL_TOOLS` adds exact names.
- **Degraded detection**: if the injection detector raises, a high-risk call is denied; other calls fall back to the heuristic and the result is marked `degraded`.
- **Enforced Mode (`enforced`)**: AgentWall actively blocks tools or payloads that violate the security policy.

```yaml
mode: audit # Change to 'enforced' to enable blocking
rules:
  - id: block_system_access
    pattern: "/etc/passwd|System32"
    verdict: BLOCK
```

## 3. Connecting Your Agents
To enable LLM monitoring, update your agent configuration:

### Python (OpenAI SDK)
```python
client = OpenAI(
    base_url="http://localhost:8000/v1",
    api_key="your_real_key" 
)
```

### CLI Agents (Aider / OpenDevin)
Set the environment variable before running the agent:
`export OPENAI_API_BASE=http://localhost:8000/v1`

## 4. Production Deployment

By default, the AgentWall development server runs with a single worker. If that worker crashes, the proxy goes down and takes your agents offline with it.

For production, it is highly recommended to use `gunicorn` with `uvicorn` workers to ensure high availability and automatic restarts:

```bash
gunicorn agentwall.main:app -w 4 -k uvicorn.workers.UvicornWorker -b 0.0.0.0:8000
```

## Human approval (HITL)

Calls to high-risk tools (`delete_db`, `send_payment`, `drop_table`, `sudo_command`, matched as
substrings of the tool name) that pass every other layer are held: the verdict is `BLOCK` and
`details.hitl.token` carries an approval token.

1. An admin lists held calls with `GET /api/hitl/pending` and decides with
   `POST /api/hitl/{token}/approve` or `POST /api/hitl/{token}/deny`. These endpoints need the
   dashboard login (admin JWT); an agent API key gets 403.
2. The agent resends the same call with the header `X-AgentWall-Approval-Token: <token>`.

The token only unlocks the exact call it was issued for (same session, agent, tool and
arguments), works once, and expires after `AGENTWALL_HITL_TTL` seconds (default 3600). Tokens are
kept in Redis when `REDIS_URL` is set, otherwise in process memory (lost on restart).
## Metrics and live alerts

- `/metrics` (Prometheus) requires auth like the rest of the API: send one of `AGENTWALL_API_KEYS`
  as `Authorization: Bearer <key>` or `X-AgentWall-Key`. `config/prometheus.yml` reads it from a
  credentials file.
- The live-alert WebSocket (`/ws/intercept`) expects `{"type": "auth", "token": "<jwt or api key>"}`
  as its first message within 5 seconds, so tokens never appear in URLs or access logs. With
  `AGENTWALL_AUTH_ENABLED=0` no auth message is needed.

## Prompt-injection classifier (optional)

```bash
pip install -r requirements-classifier.txt
python -m agentwall.layer3.classifier --download   # ~740 MB into $AGENTWALL_MODEL_DIR/prompt-injection-v2
```

| Variable | Default | Meaning |
|---|---|---|
| `AGENTWALL_CLASSIFIER` | model dir under `AGENTWALL_MODEL_DIR` | `off` disables it, or a path to the model directory |
| `AGENTWALL_CLASSIFIER_THRESHOLD` | `0.5` | classifier probability treated as a block (tuned on the dev split) |
| `AGENTWALL_LLM_SECOND_OPINION` | `1` | `0` skips the LLM and uses classifier + heuristics only (about 25 ms instead of 1-4 s) |


## Operations

- **Rate limits across replicas**: with `REDIS_URL` set, per-agent call counts (per second and per
  minute) are shared through Redis, so spreading calls over replicas or restarting one does not
  raise an agent's limit. Without Redis, each process keeps its own token buckets (single replica
  or development only).
- **Health and readiness**: `/health` only says the process is up (liveness). `/ready` returns 503
  unless the audit database answers, the audit writer is running and not backed up, and the
  intent policy is loaded (or explicitly off). The Kubernetes readiness probe uses `/ready`.
- **Session events**: `GET /api/sessions/{id}?limit=500&after=<ts>` returns at most `limit`
  (1-1000) events in time order; pass the last event's `ts` as `after` for the next page.

## Audit storage

- **DuckDB** (default): `AGENTWALL_DB` (default `agentwall_v2.duckdb`). Single process only.
- **PostgreSQL**: set `DATABASE_URL=postgresql://...` and install `psycopg2-binary`. Required for
  more than one replica. CI runs the service against a real PostgreSQL 16 server (`postgres` job,
  `tests/test_postgres.py`): startup, writes, the dashboard API, and chain verification. Writers
  take a transaction-scoped advisory lock, so several replicas append to one chain.
- **Key rotation**: each row records the `AGENTWALL_KEY_ID` it was signed with. To rotate, move the
  current key into `AGENTWALL_HMAC_KEYS` as `old_id:old_key` (comma-separated for several), then
  set a new `AGENTWALL_HMAC_KEY` and `AGENTWALL_KEY_ID`. New rows use the new key; the verifier
  checks every row with the key its `key_id` names. Rows are never rewritten.
- **Write failures**: if an audit write fails, the call fails with it; nothing is permitted without
  its audit record. (There is no local spillover file.)
- **Chain anchor** (optional): `AGENTWALL_AUDIT_ANCHOR=/path/heads.jsonl` appends each new chain head
  to that file. Ship it to storage the host cannot modify, then run
  `python -m agentwall.audit.chain <db> --anchor heads.jsonl` (DuckDB) or `GET /api/audit/verify`.
  The database is the outbox: at startup AgentWall exports the heads of any events committed but
  never anchored (a crash between commit and export), and the verifier reports how many committed
  events are still unanchored. A local file is only as strong as where you copy it to.
