# Changelog

All notable changes to this project. Versions follow [semantic versioning](https://semver.org/).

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
