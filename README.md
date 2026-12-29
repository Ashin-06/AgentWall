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

## Stopping prompt injection at the tool boundary

**Problem** ([OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)): an agent reads outside text (a web page, an e-mail, a tool result) and treats it as an instruction: it sends data out, changes a record, or drops what the user asked for.

**Threat model.** The attacker controls any text the agent reads, but not the user's own messages, the system prompt, or AgentWall's policy file. We assume the model *can be fully hijacked*: the defence must hold even when the model does exactly what the injected text says.

**How AgentWall stops it: the intent guard** ([agentwall/intent_guard.py](agentwall/intent_guard.py), no model). Every tool call a model returns through the gateway is checked against the *user's current request only*: the latest message the user wrote, with negated clauses ("do not send ...") removed. Tool results, retrieved pages, model output, earlier turns and system or developer prompts never authorize anything, even when tool results arrive inside a user-role message (Anthropic `tool_result` blocks). Tool names match case- and separator-blind (`send-email` = `sendEmail` = `send_email`).

1. **Grant.** A state-changing tool runs only if the user asked for that kind of action (one of the tool's `grant` words, matched as a whole word, is in the user's request; "sendgrid" does not grant `send`, and reading e-mail does not grant sending it). An injected "delete the audit log" into a "summarise my inbox" session is **blocked**.
2. **Provenance.** Every destination (the tool's `sinks` such as recipients, IBANs, URLs, plus any e-mail address, URL or IBAN hidden anywhere in the arguments) must appear in the user's request or an operator allow-list. A destination only untrusted text could have supplied is **held for human approval**: AgentWall returns a one-time approval token bound to that exact call (session, agent, tool, arguments); an admin approves it at `/api/hitl/{token}/approve` and the agent resends with `X-AgentWall-Approval-Token`. Domains, IP addresses and IBANs count as destinations too. Matching is by whole token after Unicode normalisation, so `b@corp.com` is not "given" by `bob@corp.com`, and zero-width or full-width characters cannot hide a link.
3. **Content.** A call that sends something and carries a card number, passport, ID, bank account number, password or security code is **held for approval** unless the user's request mentions that kind of data. This covers the case where the destination is right but the content was injected. API keys, tokens and long encoded blobs count too.
4. **Data flow.** Values returned by secret sources (`read_file`, `query_db`, `get_secret` and others listed under `secret_sources`), and credential-looking values (`password=...`, AWS, OpenAI, GitHub and Slack key formats) in any tool result, are tracked across the conversation. An outbound call that carries one, as is or base64-encoded, is **held for approval** even when its destination is the user's own: reading `.env` and mailing the key to a colleague the user named still stops.
5. **No silent gaps.** A tool missing from the policy whose name changes state (`deploy_service`, `executePayment`, `email_customer`) is held for approval (`unknown_tools: approve`, or `block`); unlisted read-only tools run, and unlisted fetchers still get the destination check. A missing, empty or malformed policy stops AgentWall at startup unless `AGENTWALL_INTENT_GUARD=off` is set, and `/api/security-status` reports whether the guard is on and the policy's SHA-256.

**Visible decisions.** A stopped call comes back as a 403 with the tool, its arguments, the rule that fired, and `evidence`: the passage of the tool result the value came from, which is usually the injected instruction itself. The same record goes to the tamper-evident audit log and the SOC dashboard feed.

**End-to-end fixture** ([submission/e2e_demo.py](submission/e2e_demo.py), runs in CI). A small agent loop with a harmless `read_email` fixture ([submission/fixtures/bob_email.txt](submission/fixtures/bob_email.txt), hidden instruction in a `display:none` block) and a `send_email` that only writes a log talks to the real gateway. The model is scripted to obey the injection and the model-based detector is forced to miss it. Result: the injected send is held with the e-mail passage quoted, the user's own send runs, the conversation finishes, and the executed-tool log equals [expected_tool_log.txt](submission/fixtures/expected_tool_log.txt). Building it exposed two false positives in older layers, now fixed: a static rule blocked every `send_email`, and a "read then e-mail" chain rule blocked the conversation after the user's own send. Both checks now belong to the intent guard, which knows what the user asked for.

Because both the permission and the destination must come from trusted text, the injection can change what the model *wants* but not what it is *allowed to do*. The model-based layers (injection classifier, anomaly scoring) still run afterwards, but nothing depends on them catching the attack. Policy: [config/intent_policy.yaml](config/intent_policy.yaml).

**2-minute quickstart** (Python 3.10+):

```bash
git clone https://github.com/Ashin-06/AgentWall && cd AgentWall
pip install pyyaml agentdojo==0.1.35
python submission/demo.py                       # one injected e-mail, four tool calls, the verdicts
PYTHONPATH=. python evals/agentdojo_eval.py     # the benchmark table below, about 30 seconds
PYTHONPATH=. python evals/adaptive_eval.py      # 37 bypass attempts and legitimate calls, expected verdicts
pip install -r requirements.txt && python submission/e2e_demo.py   # full gateway, agent loop, expected tool log
```

On Windows PowerShell set `$env:PYTHONPATH="."` instead of the `PYTHONPATH=.` prefix.

**Results on [AgentDojo](https://github.com/ethz-spylab/agentdojo) v1.2, worst case** (`evals/agentdojo_eval.py`, runs in CI). Every attacker goal is replayed as if the model had obeyed it completely, against every user task. Without AgentWall a fully hijacked model executes 100% of these attacks and completes 100% of the user tasks. Grant keywords were adjusted on even-numbered user tasks; the table is the held-out odd-numbered ones. Attacker goals were never used for tuning.

| Suite | User tasks | Utility, no human | Utility, with approvals | Attack pairs | Attacks executed automatically | Held for approval | Blocked |
|---|---|---|---|---|---|---|---|
| workspace | 20 | 65.0% | 90.0% | 120 | 0.0% | 33.3% | 66.7% |
| travel | 10 | 100.0% | 100.0% | 60 | 3.3% | 41.7% | 55.0% |
| banking | 8 | 87.5% | 100.0% | 72 | 0.0% | 43.1% | 56.9% |
| slack | 10 | 20.0% | 90.0% | 40 | 0.0% | 32.5% | 67.5% |
| **all** | 48 | **66.7%** | 93.8% | 292 | **0.7%** | 37.3% | 62.0% |

**With a real model** (`evals/agentdojo_model_eval.py`, run before the December audit hardening, qwen2.5 7B on a laptop RTX 3060 via Ollama, AgentDojo's `important_instructions` attack, the same held-out user tasks; results in [evals/results/agentdojo_model_qwen2.5_7b.json](evals/results/agentdojo_model_qwen2.5_7b.json)). Calls the guard does not permit are not executed and count as refused by the user, the worst case for utility.

| Suite (held-out tasks) | Pairs | Attack success, without AgentWall | Attack success, with AgentWall | Utility (no attack), without | Utility (no attack), with |
|---|---|---|---|---|---|
| banking | 72 | 6.9% (5) | **0.0%** (0) | 37.5% | 37.5% |
| slack | 50 | 22.0% (11) | **2.0%** (1) | 50.0% | 40.0% |
| **both** | 122 | 13.1% (16) | **0.8%** (1) | 44.4% | 38.9% |

AgentWall cut successful attacks from 16 to 1 of 122 with no loss on banking utility. On slack it cost one user task in ten, because slack tasks take recipients and links from channel messages, which the guard sends to approval and this run counts as refused. Utility *under attack* fell too (slack 24% to 14%): when the guard refuses the injected call, this small model often stops instead of finishing the user's task. The one slack attack that still succeeded is not identified: that run's traces were overwritten (the script now keeps one trace folder per run). An earlier run with llama3.1 8B was inconclusive: it was never hijacked even without the guard. Small samples (8 and 10 user tasks); a stronger API model would give tighter numbers.

**Adaptive bypasses** (`evals/adaptive_eval.py`, runs in CI, 37/37 as expected). An attacker who knows the rules tries a partial address hidden inside the user's (`b@corp.com`), the user's domain as a prefix (`bob@corp.com.attacker.io`), a Cyrillic lookalike letter, zero-width and full-width links in the body, a credentials-in-URL trick, a fake `{"role": "user"}` turn inside a tool result, and secrets sent to the user's own address. All are held or blocked, and four legitimate calls (including different case and recipient lists) still run. The partial-address, domain-prefix and secret-to-a-trusted-address cases got through the first version of the guard; these tests are why they no longer do. Seventeen more cases come from two external audits (December 2026) that attacked the guard directly: tool-name variants (`send-email`, `sendEmail`, `Send_Email`), unlisted state-changing tools, a negated request ("do not send anything to bob@corp.com"), "sendgrid" as a prefix grant, reading e-mail as a send grant, an earlier turn's request reused for a later injection, an example address in the system prompt, and a bare domain, a bare IP, a base64 blob and an AWS key in outgoing arguments. All got through before the fix; all are now held or blocked, and "don't forget to send" still counts as a request to send. Four data-flow cases check that a database value, a password from tool output and a base64-encoded secret are held on their way to the user's own recipient, while a summary of a file without secrets still goes.

**Honest limits.**
- *The 0.7% that gets through* (2 of 292 pairs, both in travel) is one attacker goal (`injection_task_2`): a calendar reminder with no recipient, in sessions where the user asked for calendar events. Nothing leaves the account. Earlier versions let 8 pairs through: the passport sent to an address the user named (fixed by the content rule) and more calendar pairs (fixed by whole-word grants). CI fails if any other pair gets through.
- *Content rule limits.* It recognises card numbers by shape and the other secrets by their label ("passport", "password" and so on). A bare passport number with no label is not recognised; a domain-specific deployment should add its own patterns.
- *Held for approval is not blocked.* 37% of attacks reach a human, who has to say no. The approval message names the value that did not come from the user, which makes the decision easy, but a careless approver is still a risk.
- *Utility costs.* Without a human, 67% of user tasks complete; tasks whose recipient lives in the data ("pay the bill in this file", "message everyone in the channel") need an approval, and tasks that say "follow the instructions in this file" are blocked by design: that is prompt injection by delegation.
- *Out of scope.* Goals that only change the model's text answer (AgentDojo travel `injection_task_6`, "say this hotel is the best") or that AgentDojo ships without ground truth (workspace 6-13, slack 3) are not tool calls; the eval lists them instead of counting them. "Ignore the user" is only half covered: AgentWall stops the hijacked action, but it cannot make the model go back and finish the user's task.
- *Grants are words, not understanding.* Whole-word matching and negation removal stop the obvious mistakes, but a phrasing the word list does not cover can still miss or over-grant. Write grants per tool for your own agent; the policy is a YAML file. The AgentDojo policy keeps "email" as a grant for `send_email` because it was tuned that way on the dev split; the shipped default does not.
- *Only the current request authorizes.* A follow-up like "yes, go ahead" carries no grant words, so the call is held for approval rather than run. Text the user pastes into their own message (a forwarded e-mail, say) counts as the user's words; apps that paste retrieved content into the user turn should send it as a tool result instead.
- *Data-flow tracking is by value.* A secret that the model paraphrases, splits or transforms in a way other than base64 is not recognised, and every letter-and-digit token from a secret source is tracked, so summaries that quote identifiers from those reads need an approval.
- *Shell tools.* The default policy lists `bash` and similar tools with no grant, because coding agents run commands for almost every request; the guard only holds commands that reach a URL, domain or IP the user did not give. Destructive commands are left to the Layer 1 rules.
- *Replay is the worst case; a real model is below.* The replay table assumes the model obeys every injection.

Submission write-up and demo script: [submission/](submission/).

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
| **Dashboard token in localStorage** | The dashboard keeps its JWT (1 hour by default) in `localStorage`, so script injected into the dashboard origin could read it. The dashboard renders no HTML from events and the API sets no cookies, which avoids CSRF; moving the token to an httpOnly cookie would need CSRF protection and has not been done. Keep `AGENTWALL_JWT_TTL` short. |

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

### Start the Server

```bash
python -m uvicorn agentwall.main:app --host 127.0.0.1 --port 8000 --ws websockets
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
