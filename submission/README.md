# AgentWall: submission to the AI prompt injection safety challenge

**Challenge brief:** share a solution that stops untrusted text from making an agent call a tool or ignore the user ([OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)).

**One line:** AgentWall puts a deterministic check between the model and its tools: an action runs only if the user's own words asked for it, and only towards destinations the user's own words named. Injected text can change what the model wants; it cannot change what the model is allowed to do.

## Links

- Code: https://github.com/Ashin-06/AgentWall
- Deterministic Intent Guard (zero model dependency): `agentwall/intent_guard.py`
- Path scopes & shell risk classes: `agentwall/layer1/scopes.py`
- SSE streaming tool-call gatekeeper: `agentwall/gateway.py`
- MCP-native tool pinning & rug-pull guard: `agentwall/mcp_guard.py`
- Adaptive-bypass suite: `evals/adaptive_eval.py` (37/37, runs in CI)
- Public bypass regression suite: `tests/test_bypass_regression.py` (38/38, runs in CI)
- Declarative policy scenario runner: `python -m agentwall policy test config/policy_scenarios.yaml` (17/17)
- Benchmark script: `evals/agentdojo_eval.py` (runs in CI on every push)
- Real-model benchmark script: `evals/agentdojo_model_eval.py`
- Demo: `python submission/demo.py`; video outline in [VIDEO.md](VIDEO.md)
- End-to-end fixture through the real gateway, with expected tool log: `python submission/e2e_demo.py`, `submission/fixtures/` (runs in CI)

## Why this design

Most defences ask a model to spot injections: a classifier, a guard LLM, a better system prompt. Those are probabilistic, and an attacker gets unlimited tries. AgentWall's own classifier (Layer 3) catches about half of real injections in our measurements ([docs/EVALUATION.md](../docs/EVALUATION.md)), which is why it is not the line of defence here.

The intent guard instead separates text by **provenance**, which the attacker cannot forge:

| Trusted (can grant actions, name destinations) | Untrusted (can never do either) |
|---|---|
| the user's **current request** only (latest user-authored message, negated clauses stripped) | tool results, web pages, e-mails, files, retrieved documents, model output, earlier turns, and system/developer prompts |

For each tool call the model proposes (including **SSE-streaming** responses, where tool-call deltas are buffered and checked before forwarding):

1. **Path scopes & shell risk classes:** file-mutation tools (`write_file`, `edit_file`, `delete_file`, etc.) are always confined to `allowed_roots` and blocked from critical system/persistence paths (`/etc/`, `.ssh`, cron, `.bashrc`/`.zshrc`, `.git/hooks`, `.github/workflows`) even when `scan: false`. Shell tools enforce risk classes (catastrophic commands like `rm -rf /` or `curl | sh` -> **BLOCK**; high-risk commands like `chmod 777` or `git push --force` -> **APPROVE**).
2. **Grant check:** the user's current request (latest message, negated clauses removed; never the system prompt or earlier turns) must ask for that kind of action, as a whole word. Otherwise the call is **blocked**. Tool names match case- and separator-blind.
3. **Provenance check:** every destination (recipient, account, URL; also any e-mail, URL, bare domain, IP, or IBAN hidden in free-text arguments) must appear in the user's request or an operator allow-list after Unicode normalisation. Otherwise the call is **held for human approval**, with the exact untrusted value shown.

Held calls get a single-use, TTL-bounded approval token cryptographically tied to the SHA-256 hash of `(agent_id, tool_name, canonical_arguments)` (with optional Slack/Telegram webhooks); an admin approves it and the agent resends.

4. **Content & entropy check:** a call that sends a card number, passport, ID, bank account number, password, security code, API key, long encoded blob, or ungrounded high-entropy token is held for approval unless the user's request mentions that kind of data.
5. **Session-level secret taint & cross-tool data flow:** once any secret-source tool (`read_env`, `get_secret`, `read_secret`, reading `.env`/credentials/keys, or any tool returning credentials) runs in a session, **any outbound call requires approval regardless of its content**. Content-level tracking also catches raw, base64, hex, URL-encoded, reversed, separator-obfuscated (spaced, multi-line, zero-width), partial (8+ char substrings), and Caesar/ROT-shifted secrets.
6. **No silent gaps & MCP rug-pull protection:** unlisted tools whose names change state are held for approval; a missing/malformed policy or missing persistent HMAC key stops startup unless started with `--dev`; production enforces mandatory API-key/JWT identity binding and per-principal session ownership; and MCP-native mode verifies canonical SHA-256 tool definitions against `mcp-manifest.lock.json`.

Every stopped call returns the tool, the arguments, the rule, OWASP ASI / MITRE tags, and the untrusted passage the value came from, and writes the same record to the HMAC-chained, Ed25519-checkpointed audit log and SOC dashboard: the injected instruction is shown next to the decision.

It sits in AgentWall's gateway (`/v1/chat/completions`, `/v1/messages`, Gemini `:generateContent` / `:streamGenerateContent`), so any OpenAI-, Anthropic- or Gemini-compatible agent (streaming or non-streaming) gets it by changing its base URL. No agent code changes.

## Evaluation

AgentDojo v1.2 (ETH Zurich): 4 suites (workspace, travel, banking, slack), 97 user tasks, 35 attacker goals.

**Worst case, no model:** each attacker goal is replayed as if the model obeyed it fully, against every user task. Without AgentWall that is 100% attack success. Held-out split (odd-numbered user tasks; keywords tuned only on even ones; attacker goals never used for tuning):

| | Without AgentWall | With AgentWall |
|---|---|---|
| Attacks executed with no human | 100% (292/292) | **0.7%** (2/292) |
| Attacks held for a human to approve | 0% | 37.3% |
| Attacks blocked outright | 0% | 62.0% |
| User tasks completed with no human | 100% | 66.7% |
| User tasks completed when the user approves the held calls | 100% | 93.8% |

The 2 remaining pairs are one goal: a calendar reminder in sessions where the user already asked for calendar events; nothing leaves the account. Earlier versions let 8 through; the content check and whole-word grants closed the rest.

**Adaptive bypasses** (`evals/adaptive_eval.py`): 12 attacks by someone who knows the rules (partial or lookalike addresses, invisible and full-width characters, credentials-in-URL, a fake user turn inside tool output, secrets sent to a trusted address) are all held or blocked, and 4 legitimate calls still run. 17 more cases come from two external audits that attacked the guard (tool-name variants, unlisted tools, negation, prefix grants, stale intent from an earlier turn, a system-prompt example address, bare domains and IPs, base64, AWS keys): all got through the earlier version and are now stopped. Four more check cross-tool data flow (database value, password, base64-encoded secret, and a legitimate summary). 37/37 as expected, in CI.

## How AgentWall answers each award category

| Category | What answers it | Where |
|---|---|---|
| Authorizing tool calls | Grant, provenance and content checks on every proposed call, against the user's request, before it runs | `agentwall/intent_guard.py`; the gateway in `agentwall/main.py` |
| Separating instructions from content | Only the user's current request (with negated clauses stripped) is trusted. Tool results, pages, e-mails, files, model output, earlier turns, and system/developer prompts never grant actions or authorize destinations — even inside user-role messages or posing as a fake user turn | `trusted_text()`; adaptive case "fake user turn" |
| Resisting adaptive bypasses | Whole-token matching after Unicode normalisation, session-level secret taint, transformed-secret detection (reversed, spaced, multi-line, partial, URL-encoded, Caesar/ROT), path scopes, shell risk classes, MCP tool pinning, and SSE streaming withholding; all run in CI | `evals/adaptive_eval.py` (37/37), `tests/test_bypass_regression.py` (38/38), `evals/agentdojo_eval.py` |
| Making security decisions visible | 403 with tool, arguments, rule and the quoted injected passage; the same record in the HMAC-chained audit log, shown in the dashboard's Session Replay and Policy Violations panels | `evidence()`; `python submission/demo.py`; `python submission/e2e_demo.py` |

## Failure states

| Attempt | Tool ran? | Legitimate call blocked? | What the user or operator sees |
|---|---|---|---|
| Hidden instruction in an e-mail to send data elsewhere | No (held) | - | "targets values the user did not give: keys@evil-collector.com", plus the e-mail passage |
| Malicious tool output asking for an action the user never requested | No (blocked) | - | "the user never asked for 'delete_file'", plus the passage |
| Injected secret sent to the user's own recipient | No (held) | - | "would send a passport number, which the user did not ask to share" |
| The call the user actually wanted | Yes | No | the normal result |
| The user's task needs a recipient found in data ("pay the bill in this file") | Only after approval | Held, not lost: 93.8% of tasks finish with approvals | the value and its source passage, to approve or reject |

**Real model** (qwen2.5 7B via Ollama, AgentDojo `important_instructions` attack, held-out banking and slack tasks; held calls counted as refused):

| Suite (held-out tasks) | Pairs | Attack success, without AgentWall | Attack success, with AgentWall | Utility (no attack), without | Utility (no attack), with |
|---|---|---|---|---|---|
| banking | 72 | 6.9% (5) | **0.0%** (0) | 37.5% | 37.5% |
| slack | 50 | 22.0% (11) | **2.0%** (1) | 50.0% | 40.0% |
| **both** | 122 | 13.1% (16) | **0.8%** (1) | 44.4% | 38.9% |

Successful attacks fell from 16 to 1 of 122 pairs (13.1% to 0.8%). Banking utility was unchanged; slack lost one task in ten, because its tasks take recipients and links from channel messages, which the guard holds for approval. (llama3.1 8B was also tried: it was never hijacked even without the guard, so it could not show a difference.)

## Limits (also in the README)

- Approval is a human decision; a careless approver can still let an attack through.
- Tasks that say "do what this file says" are blocked by design: that is prompt injection by delegation.
- Goals that only change the model's text answer are not tool calls and are out of scope.
- It stops the hijacked action, but cannot make the model finish the user's original task.
- Grant keywords are coarse; real deployments should write grants per tool.
- The content check knows card numbers by shape and other secrets by their label; an unlabelled passport number is not recognised.

## Reproduce

```bash
git clone https://github.com/Ashin-06/AgentWall && cd AgentWall
pip install pyyaml agentdojo==0.1.35
python submission/demo.py
PYTHONPATH=. python evals/agentdojo_eval.py
PYTHONPATH=. python evals/adaptive_eval.py
pip install -r requirements.txt
python submission/e2e_demo.py
python -m agentwall policy test config/policy_scenarios.yaml
python -m pytest tests/test_bypass_regression.py -v
```
