# Changelog

All notable changes to this project. Versions follow [semantic versioning](https://semver.org/).

## Unreleased

### Added
- Streaming clients (OpenAI and Anthropic formats). The answer is checked whole, then sent as events.
- Tool definitions are pinned: a changed or suspicious one is held until an admin approves it
  (`AGENTWALL_TOOL_PINNING`).
- Secrets read by one tool cannot leave through another without approval.
- PostgreSQL storage, tested in CI against a real server; several replicas append to one chain.
- Rate limits shared through Redis; `/ready`; pages of session events.
- HMAC key rotation (`AGENTWALL_HMAC_KEYS`) and an optional export of the chain head.
- A request size limit, `AGENTWALL_MAX_BODY_BYTES` (10 MB).

### Changed
- **The audit API and the live-alert WebSocket need the admin login.** An agent's key used to read every
  agent's log.
- Approval is decided by what a tool's name says it does (`AGENTWALL_HITL_CLASSES`), and the approver sees
  the real arguments.
- Shadow mode keeps every authorization block. A detector that fails denies high-risk calls.
- An error in the intent guard denies the call.
- `patch_crewai` fails if CrewAI is missing instead of doing nothing. The adapters refuse `stream=True`.
- The provider timeout is 10 minutes instead of 1. psutil 7 replaces psutil 5.

### Fixed
- An approval was bound to masked arguments, so it also covered a different recipient.
- A policy rule with a misspelt condition matched every call; it now stops the server from starting.
- Policy and RBAC were skipped for other spellings of a tool or argument name, and for nested values.
- Legacy `function_call`, custom tool calls and Gemini snake_case fields were not checked.
- A payment approved through the gateway never ran and blocked the conversation.
- LangChain and CrewAI tools ran although AgentWall had blocked them.
- Text built to be slow for the detectors stopped the server for up to 47 seconds; file events stopped it
  for minutes on Windows.
- The dashboard could receive rows that belonged to another query, and its shipped build was out of date.
- Blocked calls were logged with PII unmasked.
- Malformed requests caused 500 errors, and the Kubernetes deployment stopped at startup.

### Removed
- `failsafe.py`, `policy_watcher.py`, `active_defense/` and `adapters/cloud.py`, which did nothing, with the
  settings `AGENTWALL_FAIL_MODE`, `AGENTWALL_PIPELINE_TIMEOUT` and `AGENTWALL_SPILLOVER_LOG`.

## 2.1.0 — 2026-12-02

### Added
- Human approval end to end: high-risk calls are held, admins approve or deny through the API, and
  approval tokens are single-use and bound to the call they approve.
- The LLM gateway enforces policy on tool calls and text in requests, withholds blocked tool calls
  in responses, sanitises response text, and rejects streaming.
- A dedicated prompt-injection classifier and stronger heuristics in Layer 3, evaluated with a real
  model on a held-out split; Layer 2 evaluated on the frozen test split (`python evals/layer2_eval.py`).
- Kubernetes manifests, validated in CI with kubeconform, with non-secret settings in a ConfigMap.
- Cypress end-to-end tests for the dashboard, run in CI.
- vibeaudit (`--profile ai-agent`) as a pre-deployment CI gate; ruff in CI.
- `SECURITY.md`.

### Changed
- Auth surfaces hardened: metrics, WebSocket, API keys, login rate limiter, read-only root
  filesystem. Docker images run as non-root; compose keeps data on a `/data` volume; Redis keys expire.
- GitHub Actions pinned to commit SHAs; Cypress 16 and other dependency updates clear known advisories.
- The server listens locally by default and ships no example credentials. Python 3.13 is supported.
- The anomaly layer works without Redis.

### Fixed
- The Isolation Forest score audited every normal call; normal traffic now stays under the audit
  threshold (false-positive rate 1.0 to 0.083 on the test split).
- The Layer 3 circuit breaker trips on model errors, and the injection score reaches campaign correlation.
- The write queue could spill an unbound or stale request.
- The fallback page escapes tool names and session IDs.
- The built dashboard ships, so the login page appears.

## 2.0.0 — 2026-10-09

See [AUDIT_UPDATES.md](AUDIT_UPDATES.md).
