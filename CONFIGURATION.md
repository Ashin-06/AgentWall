# Configuration

Settings are environment variables (copy `.env.example` to `.env`) and two policy files in `config/`.

## Environment variables

| Variable | Description | Default |
| :--- | :--- | :--- |
| `AGENTWALL_ADMIN_PASSWORD` | Dashboard and approval login | random, printed at startup |
| `AGENTWALL_API_KEYS` | One `agent_id=key` per agent, comma-separated | none |
| `AGENTWALL_JWT_SECRET` | Signs dashboard logins | random per start |
| `AGENTWALL_HMAC_KEY` | Signs the audit log; set it, or old entries cannot be verified after a restart | random per start |
| `AGENTWALL_UPSTREAM_KEY` | Your real provider key. The gateway adds it; agents never see it | none: nothing is forwarded |
| `AGENTWALL_UPSTREAM_URL` | Address for OpenAI-format requests (another compatible server, LiteLLM) | `https://api.openai.com/v1/chat/completions` |
| `AGENTWALL_DB` | Audit database file | `agentwall_v2.duckdb` |
| `AGENTWALL_MAX_BODY_BYTES` | Largest request body; more gets a 413 | `10485760` |
| `AGENTWALL_TOOL_PINNING` | `0` stops holding tool definitions that change | `1` |
| `AGENTWALL_HITL_CLASSES`, `AGENTWALL_HITL_TOOLS` | What needs human approval, see below | see below |
| `AGENTWALL_SHADOW_MODE` | `1` logs what the tuned detectors would block | `0` |
| `AGENTWALL_INTENT_POLICY` | Intent guard policy file | `config/intent_policy.yaml` |
| `AGENTWALL_INTENT_GUARD` | `off` runs without the intent guard | on |

With `AGENTWALL_ENV=production` the server refuses to start with missing, short or example secrets, with
keys that are not bound to an agent, or with authentication off.

## Policy rules (config/policy.yaml)

Read at startup; restart after a change. The first matching rule decides.

```yaml
- name: "Block reads under /etc"
  tool: [read_file, read, "fs_*"]   # a name, a pattern or a list
  agent: "*"
  match:
    path: { contains: "/etc/" }     # also regex, starts_with, not_in_allowlist, max_length
  action: BLOCK                     # or AUDIT, PERMIT
  reason: "Reading /etc is not permitted"
```

A rule with a key or condition that does not exist stops the server from starting.

- Tool names match whatever their spelling: `http_post` = `httpPost` = `HTTP-Post`.
- An argument matches under its usual other names (`path` = `file_path` = `filename`, `url` = `uri`,
  `command` = `cmd`), inside nested objects and lists, and after `..`, `//` and `file://` are resolved.
  If a tool uses a name AgentWall does not know, the rule looks at all its arguments.
- Roles with their allowed tools and paths are in the `rbac` section of the same file; every path argument of a call is checked.

## Modes

- **Shadow Mode (`AGENTWALL_SHADOW_MODE=1`)**: blocks from the detectors still being tuned (injection classifier, RAG-poisoning detector, causal-chain patterns, anomaly scoring) are logged as `would_block` and let through, for baselining. Everything else is still enforced: Layer 1 policy, RBAC, rate limits, honeytoken lockdown, trust-graph delegation, human approval and the intent guard.
- **Human approval classes**: a tool whose name says it moves money, destroys data, needs privilege or touches credentials (`AGENTWALL_HITL_CLASSES`, default `financial_transfer,destructive_write,privileged,credential_access`; names are split on case and separators, so `sendPayment` counts) is held for approval. `AGENTWALL_HITL_TOOLS` adds exact names.
- **Degraded detection**: if the injection detector raises, a high-risk call is denied; other calls fall back to the heuristic and the result is marked `degraded`.

## Connecting your agents

The client's key is the **AgentWall** key of that agent, not your provider key.

```python
client = OpenAI(base_url="http://localhost:8000/v1", api_key="<AgentWall key>")
client = Anthropic(base_url="http://localhost:8000", auth_token="<AgentWall key>")
```

Tools that read environment variables, for example Aider: `OPENAI_API_BASE=http://localhost:8000/v1` and
`OPENAI_API_KEY=<AgentWall key>`. Gemini: `POST /v1/proxy/generativelanguage.googleapis.com/v1beta/models/<model>:generateContent`
with the header `X-AgentWall-Key`. The OpenAI Responses API is not supported.

Streaming clients work. AgentWall reads the whole answer, checks it and then sends it as events, so the
text arrives at once; a client that gives up early needs a longer timeout.

In-process adapters that ask AgentWall before a tool runs are in `adapters/`: LangChain and LangGraph,
CrewAI 1.x, and the OpenAI and Anthropic SDKs. Set `AGENTWALL_URL` and `AGENTWALL_API_KEY`. If AgentWall
does not answer, the tool does not run.

## Tool definitions

A model trusts the description of every tool it is offered. The gateway stores the first definition an
agent sends for a tool. A different one later, or a first one that reads like an attack (instructions to
hide something from the user, credential files, invisible characters), gets a 403 with the type
`agentwall_tools_changed`, and the model never sees it. An admin compares `new` and `previous` in
`GET /api/hitl/pending` and approves with `POST /api/hitl/{token}/approve`; from then on that definition
passes for that agent. Expect one approval when you change your own tools. Limits: the first definition
is trusted unless it looks poisoned, and a server can still change what a tool *does* without changing
its definition.

## Processes and replicas

One process with DuckDB (the default): do not start several workers. For more workers or replicas, set
`DATABASE_URL` (PostgreSQL) and `REDIS_URL`.

## Human approval (HITL)

Calls to high-risk tools (the classes above) that pass every other layer are held: the verdict is
`BLOCK` and `details.hitl.token` carries an approval token. Through the gateway the 403 has the type
`agentwall_needs_approval` and an `approval_token`; resending the same request with the token releases
the answer that was held, without asking the model again.

1. An admin lists held calls with `GET /api/hitl/pending` and decides with
   `POST /api/hitl/{token}/approve` or `POST /api/hitl/{token}/deny`. These endpoints need the
   dashboard login (admin JWT); an agent API key gets 403.
2. The agent resends the same call with the header `X-AgentWall-Approval-Token: <token>`.

The token only unlocks the exact call it was issued for (same session, agent, tool and
arguments), works once, and expires after `AGENTWALL_HITL_TTL` seconds (default 3600). Tokens are
kept in Redis when `REDIS_URL` is set, otherwise in process memory (lost on restart). The admin sees the
real arguments; the audit log has them masked.

## Metrics and live alerts

- `/metrics` (Prometheus) requires auth like the rest of the API: send one of `AGENTWALL_API_KEYS`
  as `Authorization: Bearer <key>` or `X-AgentWall-Key`. `config/prometheus.yml` reads it from a
  credentials file.
- The live-alert WebSocket (`/ws/intercept`) expects `{"type": "auth", "token": "<dashboard login token>"}`
  as its first message within 5 seconds, so tokens never appear in URLs or access logs. Like the rest of the
  audit API it needs the admin login; an agent's key is refused. With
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
