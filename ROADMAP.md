# Roadmap

What is missing today, most useful first. Done work is in [CHANGELOG.md](CHANGELOG.md); Redis state,
PostgreSQL storage, the evaluation suite and anomaly detection, once listed here, are built.

## Gateway coverage
- **OpenAI Responses API** (`/v1/responses`): returns 404. Agents must use Chat Completions.
- **MCP proxy**: AgentWall sees an MCP call only when the model asks for it or an adapter reports it.
  It does not sit between the agent and the MCP server, so results and tool lists are checked when
  they reach the model, not before.
- **Word-by-word streaming**: a streamed answer is checked whole and then sent at once. Text could be
  passed on early while tool calls are held back.
- **More providers**: only OpenAI's address can be changed (`AGENTWALL_UPSTREAM_URL`).

## Detection
- Recall of the injection layer on real attacks is about 50% ([docs/EVALUATION.md](docs/EVALUATION.md)).
- Metadata addresses written as a number (`http://2852039166/`) are audited, not blocked.
- The campaign detector's score is constant, so the system-wide lockdown tied to it never starts.
- Process attribution has only been measured in simulation ([ATTRIBUTION.md](ATTRIBUTION.md)).

## Operation
- The dashboard has no page for approvals; admins use `GET /api/hitl/pending` and the approve, deny, and revoke calls.
- `policy.yaml` is read at startup; a change needs a restart.
- Kubernetes manifests for several replicas (PostgreSQL and Redis) are not included.

## Package Publishing & Naming

- **PyPI**: Published under `agentwall-runtime` (import path remains `agentwall`) to avoid colliding with an unrelated existing `agentwall` package on PyPI.
- **npm**: Recommended scoped package name `@ashin06/agentwall` for any future published JS/TS SDK or dashboard package.
