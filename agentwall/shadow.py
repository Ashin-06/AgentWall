"""
Shadow mode - observe-only operation for the experimental detectors.

With AGENTWALL_SHADOW_MODE=1, a BLOCK that comes only from a detection layer still being tuned
(the semantic injection classifier, RAG-poisoning detector, causal-chain patterns, anomaly
scoring) is let through and logged as `would_block`. Every other block is enforced: Layer 1
policy, RBAC, rate limits, honeytoken lockdown, trust-graph delegation, human approval and
the intent guard. Shadow mode is for tuning detectors, never for switching off authorization.
"""
import os

# Detail keys of the layers whose blocks shadow mode may suppress. A BLOCK carrying any other
# key (policy, rbac, rate, honeytoken, lockdown, trust_graph, hitl, ...) is always enforced.
SHADOWABLE = {"injection", "rag", "causal", "anomaly"}


def shadowable(result: dict) -> bool:
    details = result.get("details") or {}
    return bool(details) and set(details) <= SHADOWABLE


class ShadowMode:
    def __init__(self, proxy):
        self.proxy   = proxy
        self.enabled = os.getenv("AGENTWALL_SHADOW_MODE", "0") == "1"

    async def observe(self, payload: dict) -> dict:
        result = dict(await self.proxy.evaluate(payload))
        result["shadow_mode"] = self.enabled
        result["enforced_verdict"] = result["verdict"]
        if self.enabled and result["verdict"] == "BLOCK" and shadowable(result):
            result.update(verdict="PERMIT", enforced_verdict="PERMIT", would_block=True, shadow_block=True,
                          shadow_reason=result["reason"], reason="Shadow mode: a detector would have blocked this")
        return result
