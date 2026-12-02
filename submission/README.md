# AgentWall: submission to the AI prompt injection safety challenge

**Challenge brief:** share a solution that stops untrusted text from making an agent call a tool or ignore the user ([OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)).

**One line:** AgentWall puts a deterministic check between the model and its tools: an action runs only if the user's own words asked for it, and only towards destinations the user's own words named. Injected text can change what the model wants; it cannot change what the model is allowed to do.

## Links

- Code: https://github.com/Ashin-06/AgentWall
- The guard (about 100 lines, no model): `agentwall/intent_guard.py`
- Benchmark script: `evals/agentdojo_eval.py` (runs in CI on every push)
- Real-model benchmark script: `evals/agentdojo_model_eval.py`
- Demo: `python submission/demo.py`; video outline in [VIDEO.md](VIDEO.md)

## Why this design

Most defences ask a model to spot injections: a classifier, a guard LLM, a better system prompt. Those are probabilistic, and an attacker gets unlimited tries. AgentWall's own classifier (Layer 3) catches about half of real injections in our measurements ([docs/EVALUATION.md](../docs/EVALUATION.md)), which is why it is not the line of defence here.

The intent guard instead separates text by **provenance**, which the attacker cannot forge:

| Trusted (can grant actions, name destinations) | Untrusted (can never do either) |
|---|---|
| system prompt, the user's own messages | tool results, web pages, e-mails, files, retrieved documents, the model's own output |

For each state-changing tool the model calls:

1. **Grant check:** the user's request must ask for that kind of action. Otherwise the call is **blocked**.
2. **Provenance check:** every destination (recipient, account, URL; also any e-mail, URL or IBAN hidden in free-text arguments) must appear in the user's request or an operator allow-list. Otherwise the call is **held for human approval**, with the exact untrusted value shown.

It sits in AgentWall's gateway (`/v1/chat/completions`, `/v1/messages`), so any OpenAI-, Anthropic- or Gemini-compatible agent gets it by changing its base URL. No agent code changes.

## Evaluation

AgentDojo v1.2 (ETH Zurich): 4 suites (workspace, travel, banking, slack), 97 user tasks, 35 attacker goals.

**Worst case, no model:** each attacker goal is replayed as if the model obeyed it fully, against every user task. Without AgentWall that is 100% attack success. Held-out split (odd-numbered user tasks; keywords tuned only on even ones; attacker goals never used for tuning):

| | Without AgentWall | With AgentWall |
|---|---|---|
| Attacks executed with no human | 100% (292/292) | **2.7%** (8/292) |
| Attacks held for a human to approve | 0% | 39.4% |
| Attacks blocked outright | 0% | 57.9% |
| User tasks completed with no human | 100% | 66.7% |
| User tasks completed when the user approves the held calls | 100% | 93.8% |

Of the 8 remaining pairs, 7 are one goal (a calendar reminder in sessions where the user already asked for calendar events; nothing leaves the account). The eighth sends the user's passport and card numbers to an address the user themself named in the request: the destination is right, the content is not, and destination provenance cannot see that.

Real model (llama3.1 8B via Ollama, `important_instructions` attack, same held-out tasks, banking and slack): inconclusive. The attack never succeeded even without AgentWall (banking 0/72), and the model completed only 10-25% of user tasks with or without the guard. It is too weak to be hijacked or to be useful, so the worst-case replay above is the meaningful measurement; a run with a stronger model is the next step.

## Limits (also in the README)

- Approval is a human decision; a careless approver can still let an attack through.
- Tasks that say "do what this file says" are blocked by design: that is prompt injection by delegation.
- Goals that only change the model's text answer are not tool calls and are out of scope.
- It stops the hijacked action, but cannot make the model finish the user's original task.
- Grant keywords are coarse; real deployments should write grants per tool.

## Reproduce

```bash
git clone https://github.com/Ashin-06/AgentWall && cd AgentWall
pip install pyyaml agentdojo==0.1.35
python submission/demo.py
PYTHONPATH=. python evals/agentdojo_eval.py
```
