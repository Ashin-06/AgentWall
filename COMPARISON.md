# Comparison with related tools

Checked in December 2026 against public documentation, not by running the other tools. These projects
move quickly: "not found in its docs" means we did not see it there, not that it cannot be done.

| | **AgentWall** | **LiteLLM proxy** | **Guardrails AI** | **MCP pinning tools** (RugSnare, AgentGate, mcp-pin and others) |
|---|---|---|---|---|
| Main purpose | Decide whether an agent's tool call may run | One API for many providers; keys, budgets, routing | Validate model input and output in your code | Detect changed or poisoned MCP tools |
| Where it sits | Proxy between agent and provider, or an SDK adapter | Proxy between application and provider; MCP gateway | Library in the application | Between agent and MCP server, or in CI |
| Providers | OpenAI Chat Completions, Anthropic Messages, Gemini `generateContent` | Many more | Any | Not applicable |
| Rules on tool calls and arguments | YAML policy, per-agent RBAC | [Tool permission guardrail](https://docs.litellm.ai/docs/proxy/guardrails/tool_permission), [tool policies](https://docs.litellm.ai/docs/proxy/tool_policies) | Through validators you write | Varies |
| Checks the call against what the user asked | [Intent guard](README.md#stopping-prompt-injection-at-the-tool-boundary) | Not found in its docs | Not found in its docs | Not their purpose |
| Holds changed tool definitions | Yes, in gateway requests | Not found in its docs | Not its purpose | Yes, at the MCP connection, which is earlier |
| Prompt-injection detection | Heuristics, optional classifier and LLM; about half of real injections | [Guardrails, several from partners](https://docs.litellm.ai/docs/proxy/security_owasp_llm_top10), off by default | Validators | Scans tool descriptions |
| Tamper-evident audit log | HMAC chain over every field | Not found in its docs | No | Varies |
| MCP gateway | No | [Yes](https://docs.litellm.ai/docs/mcp) | No | Some |
| License | MIT | MIT, with a commercial edition | Apache 2.0 | Varies |

**When to use what.** If you need many providers, budgets or an MCP gateway, use LiteLLM; its tool
permission rules may be all you need. AgentWall can sit in front of it (`AGENTWALL_UPSTREAM_URL`).
AgentWall is for the case where the model may be hijacked and you want a deterministic check of each call
against the user's own request, human approval bound to one exact call, and a log that shows tampering.
If your main worry is third-party MCP servers, put a tool that proxies the MCP connection there as well.

## OWASP Top 10 for LLM applications (2025)

| Risk | What AgentWall does |
|---|---|
| LLM01 Prompt injection | Intent guard on every returned tool call; partial detection in Layer 3; held tool definitions |
| LLM02 Sensitive information disclosure | File and destination rules, secret data-flow tracking, honeytokens you place; PII is masked in the log only |
| LLM03 Supply chain | Changed or poisoned tool definitions are held; nothing for models or packages |
| LLM05 Improper output handling | Tool calls checked before the agent runs them; response text sanitised |
| LLM06 Excessive agency | Policy, RBAC, rate limits, human approval |
| LLM10 Unbounded consumption | Per-agent rate limits and a request size limit; no token budgets |

## Related research
- Greshake et al., 2023, *Not what you've signed up for: Compromising Real-World LLM-Integrated
  Applications with Indirect Prompt Injection*: the attack the intent guard answers.
- Debenedetti et al., 2024, *AgentDojo*: the benchmark behind the results in the README.
