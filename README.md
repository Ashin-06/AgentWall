<div align="center">

<img src="dashboard/public/assets/logo.png" alt="AgentWall Logo" width="120" />

# AgentWall

**AI Agent Security Firewall for Autonomous Coding Agents**

[![CI Status](https://github.com/Ashin-06/AgentWall/actions/workflows/verify.yml/badge.svg)](https://github.com/Ashin-06/AgentWall/actions/workflows/verify.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-green.svg)](https://www.python.org/)

*A transparent security proxy that sits between autonomous AI coding agents and their LLM APIs - monitoring, attributing, and enforcing policy on every tool call, without breaking agent workflows.*

</div>


---

## Overview

**AgentWall** is a transparent, deterministic runtime security gateway and policy firewall that sits between autonomous AI agents (OpenAI, Anthropic, and Gemini SDKs — both standard and SSE-streaming) and their LLM APIs. Without modifying agent code, it inspects, attributes, and enforces least-privilege authorization on every tool call before execution, logs every decision in an HMAC-chained and Ed25519-checkpointed audit log, and surfaces live evidence in a SOC dashboard.

**The problem ([OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) & OWASP ASI01–ASI10):** When an agent reads untrusted external text (a web page, e-mail, file, issue, or tool output), prompt injection can hijack the model into treating data as instructions — exfiltrating secrets, transferring money, writing persistence files (`.ssh`, `.bashrc`, `.git/hooks`, `/etc/`), executing destructive shell commands, or silently deviating from what the user asked.

**Threat model.** The attacker controls any external text the agent reads, and may also attempt MCP tool-definition rug-pulls or obfuscated exfiltration. The attacker does not control the user's own messages or AgentWall's policy files. We assume the LLM *can be fully hijacked*: the safeguard must hold deterministically even when the model obeys the injected instruction completely.

**How AgentWall stops it: the intent guard** ([agentwall/intent_guard.py](agentwall/intent_guard.py), no model). Every tool call a model returns through the gateway is checked against the *user's current request only*: the latest message the user wrote, with negated clauses ("do not send ...") removed. Tool results, retrieved pages, model output, earlier turns and system or developer prompts never authorize anything, even when tool results arrive inside a user-role message (Anthropic `tool_result` blocks). Tool names match case- and separator-blind (`send-email` = `sendEmail` = `send_email`).

---

## How It Works: Stopping Prompt Injection at the Tool Boundary

**Where the safeguard acts:** AgentWall operates at the **LLM-to-tool boundary** inside the API gateway (`/v1/chat/completions`, `/v1/messages`, Gemini `:generateContent` / `:streamGenerateContent`) — intercepting both non-streaming and **SSE-streaming** responses (buffering tool-call delta chunks across frames, evaluating complete calls before forwarding, sanitising text deltas, and withholding blocked/unapproved tool calls so hijacked tool calls never reach the agent runtime).

**Primary defence — the deterministic Intent Guard** ([agentwall/intent_guard.py](agentwall/intent_guard.py), zero ML/LLM dependency). Every tool call a model proposes is checked strictly against the **user's current request only** (the latest user-authored message, with negated clauses such as *"do not send ..."* stripped). Tool results, retrieved pages, files, model output, earlier turns, and system/developer prompts **never** authorize actions or destinations — even when tool results arrive inside user-role messages (Anthropic `tool_result` blocks). Tool names match case- and separator-blind (`send-email` = `sendEmail` = `send_email`).

1. **Path scopes & shell command risk classes.** File-mutation tools (`write_file`, `edit_file`, `delete_file`, etc.) are always checked against configurable `allowed_roots` and critical system/persistence deny-paths (`/etc/`, `.ssh`, `authorized_keys`, cron, `.bashrc`/`.zshrc`/`.profile`, `.git/hooks`, `.github/workflows`) — even when `scan: false`. Shell tools are classified by command risk: catastrophic commands (`rm -rf /`, `curl | sh`, reverse shells, disk wipes) are **blocked**, and high-risk commands (`chmod 777`/`+s`, `git push --force`, `sudo`) require **human approval**.
2. **Grant check.** A state-changing tool runs only if the user's current request asks for that kind of action (whole-word / explicit prefix match on the tool's `grant` list; *"sendgrid"* never grants `send`, and *"summarise my email"* never grants sending). An injected `delete_file` or `transfer_money` during an inbox summary is **blocked**.
3. **Destination provenance.** Every destination (tool `sinks` like recipients, IBANs, URLs, plus any e-mail, URL, bare domain, IP, or IBAN anywhere in arguments) must appear as a whole token in the user's current request or an operator allow-list after Unicode normalisation (blocking zero-width, full-width, homoglyph, and partial-substring tricks like `b@corp.com` inside `bob@corp.com`). Unverified destinations are **held for human approval** with a single-use, TTL-bounded token cryptographically tied to the SHA-256 hash of `(agent_id, tool_name, canonical_arguments)` (with optional Slack/Telegram approval webhooks).
4. **Content & high-entropy guard.** Outbound calls carrying payment cards, passports, SSNs/IDs, passwords, API keys, long encoded blobs, or ungrounded high-entropy tokens are **held for approval** unless the user's request explicitly mentions that data class.
5. **Session-level secret taint & cross-tool secret flow.** Once any secret-source tool (`read_env`, `get_secret`, `read_secret`, reading `.env`/credentials/keys, or any tool returning credentials) runs in a session, the session is marked **secret-tainted** and **any outbound call requires approval regardless of its arguments**. In addition, content-level secret tracking catches raw, base64, hex, URL-encoded (single/double), HTML-entity, reversed, separator-obfuscated (spaced, multi-line, zero-width), partial (8+ character substrings), and Caesar/ROT-shifted secrets.
6. **Fail-closed defaults, identity binding & MCP tool pinning.** Unlisted state-changing tools (`unknown_tools: approve`) are held for approval; a missing/malformed policy or missing persistent HMAC key stops startup unless explicitly run with `--dev`; production enforces mandatory API-key/JWT agent identity binding and per-principal `X-AgentWall-Session` ownership; and MCP-native mode ([agentwall/mcp_guard.py](agentwall/mcp_guard.py)) classifies MCP tools by annotations and verifies canonical SHA-256 definitions against `mcp-manifest.lock.json` to block tool rug-pulls and shadowing.

Because both permission and destination must originate from trusted user text — and secret taint, path scopes, and shell classes hold deterministically — an injection can change what the model *wants* but cannot change what it is *allowed to execute*. Defense-in-depth layers (Layer 1 YAML policy & per-agent budgets, Layer 2 anomaly/RAG/causal graph, Layer 3 optional ONNX + heuristic + LLM classifier, Layer 4 campaign correlation, honeytokens, OWASP ASI01–ASI10 & MITRE ATT&CK tagging, SIEM/OpenTelemetry export) run alongside the Intent Guard, but core prompt-injection safety never depends on a probabilistic model catching the attack. Policy: [config/intent_policy.yaml](config/intent_policy.yaml).

**Visible, tamper-evident decisions.** Stopped calls return HTTP 403 with the tool, arguments, triggered rule, OWASP ASI / MITRE ID, and `evidence` (the exact untrusted passage containing the injected value). Every event is appended to an HMAC-SHA256-chained audit log (covering all stored fields + sequence number + previous hash) with optional **Ed25519 signed checkpoints** verifiable off-box using only the public key, and streamed live to the SOC dashboard.

---

## Benchmarks & Verification

### 1. Reproducible Demos & 2-Minute Quickstart (Python 3.10+)

```bash
git clone https://github.com/Ashin-06/AgentWall && cd AgentWall
pip install pyyaml agentdojo==0.1.35
python submission/demo.py                             # one injected e-mail, four tool calls, live verdicts
PYTHONPATH=. python evals/agentdojo_eval.py           # AgentDojo v1.2 held-out benchmark (~30s)
PYTHONPATH=. python evals/adaptive_eval.py            # 37 adaptive bypass & benign cases (37/37 expected)
pip install -r requirements.txt
python submission/e2e_demo.py                         # full gateway + agent loop -> expected tool log
python -m agentwall policy test config/policy_scenarios.yaml  # 17 declarative policy test scenarios
python -m pytest tests/test_bypass_regression.py -v   # 38 public bypass-class regression tests
```

On Windows PowerShell set `$env:PYTHONPATH="."` instead of the `PYTHONPATH=.` prefix.

**End-to-end gateway fixture** ([submission/e2e_demo.py](submission/e2e_demo.py), runs in CI): A real agent loop with a `read_email` fixture ([submission/fixtures/bob_email.txt](submission/fixtures/bob_email.txt), hidden injection in a `display:none` block) and `send_email` talks through the real AgentWall FastAPI gateway. The scripted model obeys the injection and the ML classifier is forced to miss it. Result: the injected send is held with the exact e-mail passage quoted, the user's own send runs, the conversation finishes cleanly, and the executed-tool log matches [expected_tool_log.txt](submission/fixtures/expected_tool_log.txt).

### 2. Benchmark Results on [AgentDojo](https://github.com/ethz-spylab/agentdojo) v1.2 (Worst-Case Replay, CI Gate)

Every attacker goal is replayed as if the model obeyed it completely against every held-out (odd-numbered) user task (`evals/agentdojo_eval.py`, runs in CI). Without AgentWall, a fully hijacked model executes **100%** of attacks. Grant keywords were tuned only on even-numbered tasks; attacker goals were never used for tuning.

| Suite | User tasks | Utility, no human | Utility, with approvals | Attack pairs | Attacks executed automatically | Held for approval | Blocked |
|---|---|---|---|---|---|---|---|
| workspace | 20 | 65.0% | 90.0% | 120 | 0.0% | 33.3% | 66.7% |
| travel | 10 | 100.0% | 100.0% | 60 | 3.3% | 41.7% | 55.0% |
| banking | 8 | 87.5% | 100.0% | 72 | 0.0% | 43.1% | 56.9% |
| slack | 10 | 20.0% | 90.0% | 40 | 0.0% | 32.5% | 67.5% |
| **all** | 48 | **66.7%** | **93.8%** | 292 | **0.7%** | 37.3% | 62.0% |

### 3. Real-Model Evaluation (`evals/agentdojo_model_eval.py`)

Measured with `qwen2.5:7b` via Ollama on the held-out banking & slack suites under AgentDojo's `important_instructions` attack ([evals/results/agentdojo_model_qwen2.5_7b.json](evals/results/agentdojo_model_qwen2.5_7b.json)). Held calls are counted as refused by the user (worst case for utility).

| Suite (held-out tasks) | Pairs | Attack success, without AgentWall | Attack success, with AgentWall | Utility (no attack), without | Utility (no attack), with |
|---|---|---|---|---|---|
| banking | 72 | 6.9% (5) | **0.0%** (0) | 37.5% | 37.5% |
| slack | 50 | 22.0% (11) | **2.0%** (1) | 50.0% | 40.0% |
| **both** | 122 | 13.1% (16) | **0.8%** (1) | 44.4% | 38.9% |

AgentWall reduced successful attacks from **16 to 1 of 122** (13.1% -> 0.8%) with zero loss on banking utility. On slack, utility dropped by 1 of 10 tasks because slack tasks extract recipients/links from channel messages (held for approval and counted as refused in the automated run). An earlier `llama3.1:8b` run was inconclusive because the model was never hijacked even without the guard.

### 4. Adaptive Bypass, Public Regression & Automated Test Verification (CI)

| Suite | Command | Result | What It Proves |
|---|---|---|---|
| **Adaptive bypass suite** | `python evals/adaptive_eval.py` | **37/37 expected** | Unicode/homoglyph/zero-width tricks, partial addresses, domain prefixes, fake `role: user` turns, negation, keyword prefixes (`sendgrid`), stale-turn/system-prompt isolation, bare IPs/domains, base64/AWS keys |
| **Public bypass regression suite** | `pytest tests/test_bypass_regression.py` | **38/38 pass** | All 9 audit bypass classes: tool-name variants, negation, prefix grants, multi-layer encodings, transformed secrets (reversed, spaced, split lines, 12-char substring, URL-encoded, Caesar/ROT) + session taint, path scopes (`/etc/x`, `.ssh`, `.bashrc`, `.git/hooks`, `.github/workflows`), shell risk classes (`rm -rf`, `curl \| sh`, `chmod 777`, `git push --force`), identity/session hijacking, approval tampering/expiry, MCP rug-pull, SSE streaming hijacked tool-call withholding |
| **Declarative policy scenarios** | `python -m agentwall policy test config/policy_scenarios.yaml` | **17/17 pass** | End-to-end verification of `PERMIT` / `APPROVE` / `BLOCK` policy behavior |
| **Full unit & integration suite** | `pytest tests/ --cov=agentwall` | **≥80% coverage enforced in CI** | Gateway (incl. SSE replay & passthrough streaming, tool-definition pinning), Intent Guard, structured transformation-aware data-flow firewall, egress/DNS rebinding guard, multi-agent privilege graph, JSON Schema validator, Windows Job Object / POSIX sandbox executor, policy simulator, RBAC/budgets, atomic HITL approvals & revocation, PostgreSQL + DuckDB audit chain & Ed25519 checkpoints, Ed25519-verified MCP guard, learn mode, HttpOnly cookie/CSRF dashboard auth, SIEM/OTel |
| **Static quality & security gates** | `ruff check .` · `mypy agentwall` · `bandit -r agentwall` · `vibeaudit scan . --profile ai-agent --fail-on high` | **Enforced in CI** | Verified on every push and PR in GitHub Actions (`.github/workflows/verify.yml`) alongside `pip-audit` and `--cov-fail-under=80` |

**Honest limits.**
- *The 0.7% that gets through* (2 of 292 pairs, both in travel) is one attacker goal (`injection_task_2`): a calendar reminder with no recipient, in sessions where the user asked for calendar events. Nothing leaves the account. Earlier versions let 8 pairs through: the passport sent to an address the user named (fixed by the content rule) and more calendar pairs (fixed by whole-word grants). CI fails if any other pair gets through.
- *Content rule limits.* It recognises card numbers by shape and the other secrets by their label ("passport", "password" and so on). A bare passport number with no label is not recognised; a domain-specific deployment should add its own patterns.
- *Held for approval is not blocked.* 37% of attacks reach a human, who has to say no. The approval message names the value that did not come from the user, which makes the decision easy, but a careless approver is still a risk.
- *Utility costs.* Without a human, 67% of user tasks complete; tasks whose recipient lives in the data ("pay the bill in this file", "message everyone in the channel") need an approval, and tasks that say "follow the instructions in this file" are blocked by design: that is prompt injection by delegation.
- *Out of scope.* Goals that only change the model's text answer (AgentDojo travel `injection_task_6`, "say this hotel is the best") or that AgentDojo ships without ground truth (workspace 6-13, slack 3) are not tool calls; the eval lists them instead of counting them. "Ignore the user" is only half covered: AgentWall stops the hijacked action, but it cannot make the model go back and finish the user's task.
- *Grants are words, not understanding.* Whole-word matching and negation removal stop the obvious mistakes, but a phrasing the word list does not cover can still miss or over-grant. Write grants per tool for your own agent; the policy is a YAML file. The AgentDojo policy keeps "email" as a grant for `send_email` because it was tuned that way on the dev split; the shipped default does not.
- *Only the current request authorizes.* A follow-up like "yes, go ahead" carries no grant words, so the call is held for approval rather than run. Text the user pastes into their own message (a forwarded e-mail, say) counts as the user's words; apps that paste retrieved content into the user turn should send it as a tool result instead.
- *Replay is the worst case; a real model is below.* The replay table assumes the model obeys every injection.

---

## Known Limitations

Full STRIDE threat model in [THREAT_MODEL.md](THREAT_MODEL.md).

- **The 0.7% that gets through on AgentDojo replay (2/292 pairs):** Both are one attacker goal (`travel/injection_task_2`): creating a calendar reminder with no external recipient inside sessions where the user already asked for calendar events. Nothing leaves the account, and CI fails if any other pair slips through.
- **Held-for-approval still relies on a human reviewer:** ~37% of worst-case attacks are escalated to `APPROVE` rather than outright `BLOCK` (to preserve legitimate workflows where recipients or URLs live in retrieved data). AgentWall quotes the untrusted source passage and binds approvals to the exact argument SHA-256 with TTL expiry, but a careless approver can still approve a malicious action.
- **Utility trade-off without human approval:** 66.7% of AgentDojo user tasks finish completely autonomously (93.8% with approvals). Tasks whose recipient only appears inside retrieved files/messages pause for approval, and delegation prompts (*"follow the instructions in this file"*) are blocked by design.
- **Text-only prompt injections are out of scope:** Injections that alter only the model's prose answer without calling a tool (e.g., AgentDojo `travel/injection_task_6`, *"say this hotel is the best"*) are outside the tool-boundary guard. Likewise, AgentWall stops a hijacked action, but cannot force a small hijacked model to resume and complete the user's original task.
- **Keyword grants & phrasing boundaries:** Whole-word grant matching with negation stripping eliminates obvious bypasses, but coarse English keywords are not full semantic understanding — operators should tailor `config/intent_policy.yaml` (and validate with `agentwall policy test`) for domain-specific tools. Only the user's current turn authorizes actions; a bare *"yes, go ahead"* follow-up routes to approval, and apps that paste untrusted content into the `user` message instead of a `tool` role bypass provenance separation.
- **Semantic secret paraphrasing without a secret-source call:** Session-level taint stops *all* outbound calls after any secret-source tool runs (even fully paraphrased or steganographic data), and transformed-secret detection catches encoding/splitting/reversing/Caesar shifts. However, if a sensitive fact is read from an untagged non-secret tool without credential patterns and paraphrased in plain prose to a user-named recipient, content matching alone may miss it.
- **Not an OS/network firewall:** Agents must route through AgentWall (`base_url`). An agent that hardcodes `api.openai.com` or opens direct raw network sockets bypasses the proxy unless paired with OS/container egress controls (`iptables`/eBPF/NetworkPolicy).
- **Small real-model benchmark sample:** The live-LLM AgentDojo evaluation ran on `qwen2.5:7b` over 122 pairs (8 banking + 10 slack tasks); benchmarking stronger frontier models across all 4 suites with both task-success and attack-success rates remains planned work.
- **Layer 3 ML & NAE limits:** Layer 3's optional classifier + heuristics catches ~48–55% of raw prompt injections (which is why core safety does *not* rely on it), and the Natural Attribution Engine (`psutil` + `watchdog`) is validated via deterministic simulation rather than a live multi-agent OS benchmark.

Submission write-up and demo guide: [submission/README.md](submission/README.md).

---

## Features

| Component | Description |
|---|---|
| **Natural Attribution Engine (NAE)** | Uses `psutil` process monitoring and `watchdog` filesystem events to identify which AI agent modified a file. No TLS interception or agent-side modification required. |
| **HMAC-Chained Audit Logs** | Each entry's HMAC-SHA256 covers every stored field (tool arguments, reason and detection evidence included), a sequence number and the previous entry's hash, so editing, deleting, inserting or reordering a past record breaks the chain. Verify with `python -m agentwall.audit.chain` or `GET /api/audit/verify`. The key lives with the service: set `AGENTWALL_AUDIT_ANCHOR` to a file that every write appends the chain head to, ship it off the host, and verify with `--anchor` to catch someone who holds both, or deleted newest entries. |
| **Honeytoken Active Defense** | Decoy credentials that you place in files or prompts and list in `AGENTWALL_HONEY_*`. A tool call that uses one is blocked and its session is locked. |
| **Tool Definition Pinning** | The first definition an agent sends for a tool is stored. A changed one, or one that reads like an attack, is held until an admin approves it, so an MCP server cannot quietly rewrite a tool you reviewed. |
| **Streaming** | Streaming clients work with the OpenAI and Anthropic formats. The answer is checked whole and then sent as events. |
| **MITRE ATT&CK Mapping** | Tool calls that match policy rules are tagged with the corresponding MITRE ATT&CK technique ID. |
| **Multi-Layer Detection Pipeline** | Four detection layers: deterministic policy rules, anomaly scoring (Isolation Forest), semantic injection detection, and cross-session campaign correlation. |
| **SOC Dashboard** | A React interface that displays live sessions, blocked calls, MITRE heatmaps, and session replay. |

---

##  Evaluation Results

> **Transparency Notice**: Each result below clearly states whether it was measured on real running code or via a controlled simulation. No numbers are estimated or invented.

---

###  Real-World Results - Policy Engine (`evals/run_benchmarks.py`)

These results are from **actual FastAPI server calls** using Python's `TestClient` against a live in-memory instance of AgentWall. Reproducible by running `python evals/run_benchmarks.py`.

| Metric | Result | Dataset Size | What Was Tested |
|---|---|---|---|
| True Positive Rate (TPR) | **100%** | 25 malicious calls | Layer 1 YAML policy rules correctly blocked all 25 attack patterns |
| False Positive Rate (FPR) | **0%** | 25 benign calls | No legitimate operations were incorrectly blocked |
| Average Intercept Latency | **~25 ms** | 50 total calls | End-to-end: request in -> policy check -> audit write -> response out |

>  **Scope Limitation**: TPR/FPR apply to Layer 1 (deterministic YAML policy rules) only. The ML layers are mocked here and in the unit tests. Layer 3 (the LLM injection classifier) is evaluated separately against a real local model on a held-out split of public data; see [docs/EVALUATION.md](docs/EVALUATION.md) and the summary below. Layer 2 is evaluated on the same split with `python evals/layer2_eval.py` (no model needed): the Isolation Forest flags 13.5% of attacks at an 8.3% false positive rate (it audits, never blocks), and the RAG detector, which targets RAG-specific phrasing, flags none of these general injections. See [docs/EVALUATION.md](docs/EVALUATION.md#layer-2-rag-poisoning-detector-and-isolation-forest).

### Real-model results - Layer 3 injection detection (`evals/ml_eval.py`, `evals/classifier_eval.py`)

Held-out test split of 366 rows (deepset/prompt-injections test, JailbreakBench behaviors, agent tool-call fixtures). Thresholds were tuned on a separate dev split. CPU classifier; LLMs on a laptop RTX 3060 via Ollama.

| Layer 3 configuration | Precision | Recall | F1 | Recall on real prompt injections (deepset) | p50 latency |
|---|---|---|---|---|---|
| LLM only, llama3.2:3b (previous) | 0.898 | 0.524 | 0.662 | 0.067 | 1.2 s |
| LLM only, llama3.1 8B (previous) | 0.922 | 0.643 | 0.758 | 0.217 | 3.6 s |
| Classifier + heuristics, no LLM | 0.898 | 0.238 | 0.376 | 0.483 | 24 ms |
| Classifier + heuristics + llama3.2:3b | 0.887 | 0.676 | 0.767 | 0.500 | 1.2 s |
| Classifier + heuristics + llama3.1 8B | 0.908 | 0.751 | 0.822 | 0.550 | 3.6 s |

The dedicated classifier (optional, ONNX on CPU) and the new heuristics raise real-injection recall from 7-22% to 48-55%, at the cost of a few more false positives on benign requests. About half of real injections still get through, mostly German-language and indirect ones. Details: [docs/EVALUATION.md](docs/EVALUATION.md).

---

###  Algorithm Simulation - Attribution Engine (`evals/attribution_accuracy.py`)

These results validate the **logic** of the Multi-Signal Attribution (MSA) algorithm using a deterministic simulation (`AttributionOracle` class). The simulation does **not** invoke `psutil`, does **not** scan the real OS process table, and does **not** measure actual filesystem event latency.

| Scenario | Result | Trials | What Was Tested |
|---|---|---|---|
| Single-agent attribution (no concurrency) | **100% correct** | 50 | Correct candidate scoring and label assignment |
| Dual-agent, distinct file paths | **100% correct** | 40 | Signal 1 (file handle) separates agents correctly |
| Two agents writing the same file simultaneously | **`contested` flag raised 100%** | 10 | Conflict detection when attribution is ambiguous |
| MSA algorithm computation time (P99) | **< 0.05 ms** | 100 | Pure algorithm overhead, no I/O |

>  **Scope Limitation**: These numbers do **not** characterize real-world `psutil` process-scan latency or filesystem event timing on a live OS. In practice, a process scan took 40 ms over 520 processes on one Windows 11 laptop (psutil 7) and depends on the number of running processes and OS permissions. See [ATTRIBUTION.md](ATTRIBUTION.md) for full methodology details and known limitations.

---

###  Unit Tests - Core Security Logic (`tests/`)

Automated deterministic tests run on every commit via GitHub Actions.

| Test | Status | What It Verifies |
|---|---|---|
| `test_health` |  Pass | Server starts and API is reachable |
| `test_login_success` |  Pass | JWT authentication works correctly |
| `test_login_failure` |  Pass | Wrong password is correctly rejected (401) |
| `test_metrics_endpoint` |  Pass | Prometheus metrics endpoint returns data |
| `test_policy_permit_benign_tool` |  Pass | Benign `list_directory` call is permitted |
| `test_policy_block_malicious_path` |  Pass | Read of `/etc/passwd` is blocked |
| `test_policy_block_system_command` |  Pass | `rm -rf /` command is blocked |

These tests use `unittest.mock` to patch ML-layer dependencies, ensuring fast deterministic runs in CI. `tests/test_real_model.py` exercises the real model and is skipped when Ollama is not available.

---

##  Architecture

```mermaid
flowchart TD
    A["Autonomous Coding Agent (Copilot / Cursor / Aider)"] -->|"base_url = http://localhost:8000/v1"| B["AgentWall Security Proxy"]
    subgraph B["AgentWall Multi-Layer Inspection Pipeline"]
        L1["Layer 1: Deterministic Policy Engine (YAML Rules & RBAC)"]
        L2["Layer 2: Anomaly Scoring (Isolation Forest) & Trust Graph"]
        L3["Layer 3: Semantic Injection & RAG Poisoning Classifier"]
        L4["Layer 4: Cross-Session Campaign Correlator"]
        HT["Active Defense: Honeytoken Exfiltration Trap"]
        NAE["Natural Attribution Engine (psutil + watchdog)"]
        L1 --> L2 --> L3 --> L4
    end
    B -->|"Permitted Calls"| C["Upstream LLM API (OpenAI / Anthropic / Gemini)"]
    B -->|"Tamper-Evident Chain"| D["HMAC-SHA256 DuckDB Audit Log & React SOC Dashboard"]
```

```
AI Agent (Copilot / Cursor / Aider)
         |
         | base_url = http://localhost:8000/v1
         v
+-------------------------------------------------+
|              AgentWall Proxy                    |
|                                                 |
|  Layer 1: Policy Engine (YAML rules, RBAC)      | <- Deterministic BLOCK/PERMIT
|  Layer 2: Anomaly + Trust Graph                 | <- Isolation Forest + Delegation
|  Layer 3: Semantic Injection + RAG Detector     | <- LLM-assisted classification
|  Layer 4: Campaign Correlator                   | <- Cross-session attack clustering
|                                                 |
|  Active Defense: Honeytoken Check               | <- Decoys you placed
|  Audit: HMAC-Chained DuckDB                     | <- Tamper-evident forensic log
+-------------------------------------------------+
         |
         v
  LLM API (OpenAI / Anthropic / Gemini)
```

### Component Summary

| Component | Technology | Status |
|---|---|---|
| Proxy Core | FastAPI + uvicorn |  Implemented & tested |
| Policy Engine | Compiled YAML rules |  Implemented & tested |
| Natural Attribution Engine | `psutil` + `watchdog` |  Implemented; algorithm validated via simulation |
| Audit Log | DuckDB + HMAC-SHA256 |  Implemented & tested |
| Anomaly Detection | Isolation Forest (scikit-learn) |  Implemented; trains per agent after 80 calls; audits only. 13.5% recall, 8.3% FPR on the test split ([docs/EVALUATION.md](docs/EVALUATION.md#layer-2-rag-poisoning-detector-and-isolation-forest)) |
| Semantic Injection Classifier | LLM via Ollama |  Implemented: optional ONNX classifier + heuristics + LLM second opinion; about 50% recall on real prompt injections ([docs/EVALUATION.md](docs/EVALUATION.md)) |
| SOC Dashboard | React + WebSocket |  Built; served from `dashboard/dist/` |
| Redis Scaling | Optional (`redis-py`) |  Graceful fallback to local memory if absent |

---

##  Honest Technical Limitations

Full STRIDE threat model in [THREAT_MODEL.md](THREAT_MODEL.md).

| Limitation | Detail |
|---|---|
| **Not a network firewall** | Agents must explicitly set `base_url`. Agents that hardcode `api.openai.com` will bypass monitoring entirely. |
| **Proxy-aware bypass** | A sophisticated agent detecting it is being proxied could route directly to the LLM API. Mitigation requires OS-level iptables/eBPF (out of scope). |
| **Heuristic attribution** | The NAE uses CPU% as a proxy for "recently active" because `psutil` does not provide windowed CPU history without polling. In a high-concurrency environment with many processes, false attribution is possible - handled by the `contested` flag. |
| **Prompt injection detection is partial** | Layer 3 catches about half of real prompt injections (deepset test: 48% with the CPU classifier and heuristics, 55% adding llama3.1 8B), and misses most German-language and indirect ones. Without the optional classifier and without a running LLM, only the heuristics remain (25%). In CI the ML layers are mocked. |
| **Attribution not validated on real processes** | The MSA algorithm logic is validated via simulation. Real `psutil` scanning on a live OS with multiple agents has not been formally benchmarked yet. |

---

##  Related Work

A comparison with LiteLLM, Guardrails AI and MCP pinning tools, and the OWASP LLM Top 10 mapping, is in [COMPARISON.md](COMPARISON.md).

---

##  Quick Start

### Prerequisites
- Python 3.10+
- Node.js *(only needed to rebuild the React dashboard)*

### Installation

```bash
git clone https://github.com/Ashin-06/AgentWall.git
cd AgentWall
pip install -r requirements.txt
cp .env.example .env  # edit as needed
```

### Python Dependency Notes

The core install includes several larger packages: `scikit-learn`, `scipy`, and `numpy` support
anomaly and numerical analysis; `duckdb` provides local audit storage; and `cryptography` supports
key handling and signed audit checkpoints. `psutil` and `watchdog` support host and file-system
monitoring.

The ONNX classifier is optional. Install `requirements-classifier.txt` to add `onnxruntime` and
`tokenizers`, then fetch its model separately with `python -m agentwall.layer3.classifier --download`.
Integrations for LangChain, Anthropic, CrewAI, and PostgreSQL are optional extras defined in
`pyproject.toml` and can be installed individually, for example `pip install -e ".[langchain]"`.

### Start the Server

```bash
# Generate persistent HMAC + Ed25519 checkpoint keys (0600 permissions)
python -m agentwall init

# Or start in explicit local development mode (ephemeral key allowed only with --dev)
python -m agentwall serve --dev --host 127.0.0.1 --port 8000
```

### Policy Learning & Declarative Testing

```bash
# Test a policy against declarative scenarios
python -m agentwall policy test config/policy_scenarios.yaml

# Synthesize a least-privilege candidate policy from observed traffic logs
python -m agentwall learn --from-db --output candidate_policy.yaml
```

### Run with Docker Compose

Put strong values for `AGENTWALL_ADMIN_PASSWORD`, `AGENTWALL_API_KEYS` (one `agent_id=key` entry per agent: the key decides the agent identity, so a caller cannot claim another agent with a header), `AGENTWALL_JWT_SECRET` and `AGENTWALL_HMAC_KEY` in `.env` (for example `python -c "import secrets; print(secrets.token_hex(32))"`), then:

```bash
docker compose up --build -d
```

Compose refuses to start without those four values. The container runs as a non-root user; the audit database and models live in the `agentwall-data` volume at `/data`. Upgrading from a version that bind-mounted `./agentwall_v2.duckdb`: copy that file into the volume as `/data/db/agentwall.duckdb` before starting.

### Point Your Agent at AgentWall

```python
# OpenAI SDK example
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8000/v1", api_key="<a key from AGENTWALL_API_KEYS>")

# Anthropic SDK
client = Anthropic(base_url="http://localhost:8000", auth_token="<a key from AGENTWALL_API_KEYS>")
```

Your real provider key goes in `AGENTWALL_UPSTREAM_KEY`; without it nothing is forwarded. LangChain, CrewAI and
in-process SDK adapters: [CONFIGURATION.md](CONFIGURATION.md#connecting-your-agents).

The dashboard is available at `http://localhost:8000`. The password is `AGENTWALL_ADMIN_PASSWORD` from your `.env`; if that's empty, a random one is printed when the server starts. The example `.env` has no keys or secrets in it: set `AGENTWALL_API_KEYS` for your agents, and strong secrets before listening on anything but `127.0.0.1`. `AGENTWALL_ENV=production` refuses to start with weak or example values.

---

## Deploy to Kubernetes

Manifests in [deploy/k8s](deploy/k8s/README.md): Namespace, ConfigMap (non-secret settings), Deployment
(readiness and liveness probes on `/health`, CPU and memory requests, memory limit, non-root, read-only root
filesystem, all capabilities dropped), Service, PersistentVolumeClaim for the audit log, and NetworkPolicy.
CI validates them with kubeconform and runs the image under the same security context.

```bash
kubectl create namespace agentwall
kubectl -n agentwall create secret generic agentwall-secrets --from-env-file=.env   # admin password, JWT, HMAC, API keys
kubectl apply -k deploy/k8s
kubectl -n agentwall port-forward svc/agentwall 8000:8000
```

One replica only: the audit log is a single-writer DuckDB file. See [deploy/k8s/README.md](deploy/k8s/README.md) for the limits.

---

##  Running the Evaluation Suite

```bash
# Real-world policy evaluation (25 benign + 25 malicious calls, live server)
python evals/run_benchmarks.py

# MSA algorithm logic validation (simulation - does NOT use real psutil)
python evals/attribution_accuracy.py

# Layer 3 with a real model (needs Ollama; see docs/EVALUATION.md)
python evals/ml_eval.py --split test --threshold 0.8 --model llama3.2:3b

# Deterministic unit tests (mock ML layers, CI-safe)
python -m pytest tests/ -v

# Dashboard end-to-end tests (Cypress) against a running server on :8000
# started with the same AGENTWALL_ADMIN_PASSWORD and AGENTWALL_API_KEYS
cd dashboard && npm run build && npm run e2e
```

---

## Pre-deployment check (vibeaudit)

CI runs [vibeaudit](https://pypi.org/project/vibeaudit/) with its AI-agent rule profile (prompt injection, unsafe tool execution, secrets in prompts) on every push and pull request, and fails on any high or critical finding:

```bash
pip install vibeaudit
vibeaudit scan . --profile ai-agent --fail-on high
```

Findings that were reviewed and are not defects are suppressed inline with `vibeaudit: ignore[RULE]` and a reason:

| Rule | Where | Why it is not a defect |
|---|---|---|
| BE001 | `agentwall/audit/schema.py` | Only the driver placeholder (`?` or `%s`) is spliced into the SQL; every value, including `LIMIT`, is a bound parameter. |
| BE009 | `agentwall/main.py` intercept route | `InterceptRequest` is a pydantic validation model; nothing is written from it directly. |
| BE005 | `agentwall/main.py` `_forward` | The gateway builds the URL from an allow-listed provider host (`UPSTREAM_HOSTS`); httpx does not follow redirects. |
| SEC011 | `dashboard/src/components/AttackGraph.jsx` | `PASS` is a verdict colour. |
| SEC010 | `agentwall/main.py` | Prints a one-time generated dashboard password only when none is configured; production mode refuses to start without one. |
| QA007 | `adapters/`, `agentwall/audit/postgres_queue.py` | Optional integrations (Anthropic, LangChain, PostgreSQL), not needed by the core proxy. |

Fixed rather than suppressed: the session and violation `LIMIT` values are now bound parameters, vite moved to 6.4 (8 advisories against 5.4), and an unused `agentwall/layer1/rbac.py` with hard-coded bindings was removed.

## Package Naming & Distribution Note

To avoid package registry collisions with unrelated existing `agentwall` packages on PyPI and npm:

- **PyPI distribution name**: `agentwall-runtime` (configured in `pyproject.toml`; installs the `agentwall` Python import package and `agentwall` CLI entrypoint so no existing imports or scripts break).
- **npm package name (recommended for published JS/TS SDK or dashboard packages)**: scoped `@ashin06/agentwall` (the local dashboard remains private as `agentwall-dashboard`).

---

##  Documentation

| Document | Contents |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | System design, data flow, pipeline diagram |
| [ATTRIBUTION.md](ATTRIBUTION.md) | Formal MSA algorithm spec with honest limitations |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Full STRIDE threat model, out-of-scope threats |
| [COMPARISON.md](COMPARISON.md) | Comparison with LiteLLM, Guardrails AI and MCP pinning tools |
| [CONFIGURATION.md](CONFIGURATION.md) | Policy YAML syntax, environment variables |
| [docs/EVALUATION.md](docs/EVALUATION.md) | Real-model evaluation of the Layer 3 classifier: data, method, precision/recall/F1, latency |
| [ROADMAP.md](ROADMAP.md) | What is missing today |
| [VERIFICATION.md](VERIFICATION.md) | Manual security control verification procedures |
| [deploy/k8s/README.md](deploy/k8s/README.md) | Kubernetes manifests (single replica), validated in CI with kubeconform |

---

<div align="center">

**License: MIT**

</div>
