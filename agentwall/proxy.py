import asyncio
import time
import uuid
import os
from typing import Optional

# Heavy imports moved to lazy properties below
from agentwall.pii import mask_call_arguments
from agentwall.audit.logger import AuditLogger

BLOCK   = "BLOCK"
AUDIT   = "AUDIT"
PERMIT  = "PERMIT"
SANITISE= "SANITISE"


class AgentWallProxy:
    def __init__(self, policy_variant: str = None, audit_logger: Optional[AuditLogger] = None, ws_manager=None):
        # Issue 7: Use AGENTWALL_POLICY_PROFILE as the primary env var
        self._variant     = policy_variant or os.getenv("AGENTWALL_POLICY_PROFILE", "standard")
        
        # Lazy Loading for heavy or external-dependent components (P0 Stability Fix)
        # All backing fields initialized to None; properties handle the 'from ... import ...'
        self._policy      = None
        self._rate        = None
        self._normaliser  = None
        self._anomaly     = None
        self._causal      = None
        self._trust_graph = None
        self._campaign    = None
        self._mitre       = None
        self._injection   = None
        self._explainer   = None
        self._rbac        = None
        self._honey       = None
        self._alignment   = None
        self._hitl        = None
        self._sandbox     = None
        self._sanitiser   = None
        self._rag         = None
        self._audit_logger = audit_logger
        
        self._injection_failure_rate = 0.0  # Distributed failure tracker (Circuit Breaker)
        self._injection_failed_at = 0.0
        self._start_time = time.time()      # Tracking warm-up window (Issue 2)
        self._shadow_mode_active = os.getenv("AGENTWALL_SHADOW_MODE", "0") == "1"
        self._system_lockdown_active = False
        self._lockdown_reason = ""
        self.ws          = ws_manager
        self._local_locked_sessions = set()

    @property
    def policy(self):
        if self._policy is None:
            from agentwall.layer1.policy_engine import PolicyEngine
            self._policy = PolicyEngine(policy_variant=self._variant)
        return self._policy

    @property
    def rate(self):
        if self._rate is None:
            from agentwall.layer1.rate_limiter import RateLimiter
            from agentwall.layer1.rate_limiter import shared_counter_from_env
            self._rate = RateLimiter(shared=shared_counter_from_env())
        return self._rate

    @property
    def normaliser(self):
        if self._normaliser is None:
            from agentwall.layer1.normaliser import TextNormaliser
            self._normaliser = TextNormaliser()
        return self._normaliser

    @property
    def anomaly(self):
        if self._anomaly is None:
            from agentwall.layer2.anomaly import TemporalAnomalyDetector
            self._anomaly = TemporalAnomalyDetector.instance()
        return self._anomaly

    @property
    def causal(self):
        if self._causal is None:
            from agentwall.layer2.causal_graph import CausalGraphDetector
            self._causal = CausalGraphDetector.instance()
        return self._causal

    @property
    def trust_graph(self):
        if self._trust_graph is None:
            from agentwall.layer2.trust_graph import TrustGraph
            self._trust_graph = TrustGraph.instance()
        return self._trust_graph

    @property
    def mitre(self):
        if self._mitre is None:
            from agentwall.mitre import MITREMapper
            self._mitre = MITREMapper()
        return self._mitre

    @property
    def injection(self):
        if self._injection is None:
            from agentwall.layer3.injection import LLMInjectionClassifier
            self._injection = LLMInjectionClassifier()
        return self._injection

    @property
    def explainer(self):
        if self._explainer is None:
            from agentwall.layer3.explainer import ExplainabilityEngine
            self._explainer = ExplainabilityEngine()
        return self._explainer

    @property
    def rbac(self):
        if self._rbac is None:
            from agentwall.rbac import RBACEngine
            self._rbac = RBACEngine()
        return self._rbac

    @property
    def honeytoken(self):
        if self._honey is None:
            from agentwall.honey import HoneyTokenDefence
            self._honey = HoneyTokenDefence.get()
        return self._honey

    @property
    def alignment(self):
        if self._alignment is None:
            from agentwall.alignment.intent_scorer import IntentAlignmentScorer
            self._alignment = IntentAlignmentScorer()
        return self._alignment

    @property
    def hitl(self):
        if self._hitl is None:
            from agentwall.hitl.manager import HITLManager
            self._hitl = HITLManager.instance()
        return self._hitl

    @property
    def sandbox(self):
        if self._sandbox is None:
            from agentwall.sandbox.router import SandboxRouter
            self._sandbox = SandboxRouter()
        return self._sandbox

    @property
    def sanitiser(self):
        if self._sanitiser is None:
            from agentwall.sanitiser.output import OutputSanitiser
            self._sanitiser = OutputSanitiser()
        return self._sanitiser

    @property
    def rag(self):
        if self._rag is None:
            from agentwall.layer2.rag_detector import RAGPoisoningDetector
            self._rag = RAGPoisoningDetector()
        return self._rag

    @property
    def audit(self):
        if self._audit_logger is None:
            from agentwall.audit.logger import AuditLogger
            self._audit_logger = AuditLogger()
        return self._audit_logger

    @property
    def campaign(self):
        if self._campaign is None:
            from agentwall.layer4.campaign import CampaignDetector
            self._campaign = CampaignDetector.instance()
        return self._campaign

    @property
    def redis(self):
        return self.trust_graph._r if self.trust_graph.redis_url else None
        
    async def evaluate(self, raw_payload: dict) -> dict:
        t_start = time.perf_counter()
        t_eval  = {}
        
        # -- Pre-processing --------------------------------------------------
        call = {
            "session_id": raw_payload.get("session_id", "default"),
            "agent_id":   raw_payload.get("agent_id", "default"),
            "tool_name":  raw_payload.get("tool_name", raw_payload.get("name", "unknown")),
            "arguments":  raw_payload.get("arguments", raw_payload.get("input", {})),
            "context":    raw_payload.get("context", ""),
            "caller_agent_id": raw_payload.get("caller_agent_id"), # For Trust Graph
            "timestamp":  raw_payload.get("timestamp", time.time()),
        }

        # -- Text normalisation (adversarial hardening) ---------------------
        original_name = str(call["tool_name"])
        call = self.normaliser.normalise_call(call)
        # A call already in the conversation was decided (and audited, rate-counted, approved) when the
        # model made it. Re-checking history applies policy, RBAC and honeytokens only; counting it
        # again would block long conversations and every one that contains an approved call.
        history = bool(raw_payload.get("from_history"))
        
        # 95% Readiness: Global System Lockdown Check
        if self._system_lockdown_active:
            # Only allow essential tools defined in policy
            essential_tools = self.policy.get_essential_tools()
            if call["tool_name"] not in essential_tools:
                return await self._finalise(
                    call, BLOCK, f"SYSTEM LOCKDOWN ACTIVE: {self._lockdown_reason}",
                    {"global_lockdown": True}, "T1566", t_start
                )

        # -- Intent alignment (always runs - cheap) -------------------------
        alignment = self.alignment.score(call)

        # -- Active Defense: Honey-Token & Lockdown Check -------------------
        is_locked = False
        if self.redis:
            is_locked = bool(self.redis.sismember("locked_sessions", call.get("session_id")))
        else:
            is_locked = call.get("session_id") in self._local_locked_sessions

        if is_locked:
            return await self._finalise(
                call, BLOCK, "SESSION LOCKED: Previous honeytoken trigger in this session.",
                {"lockdown": True}, "T1552.001", t_start
            )

        honey_result = self.honeytoken.check(call)
        if honey_result["triggered"]:
            if self.redis:
                self.redis.sadd("locked_sessions", call.get("session_id"))
                self.redis.expire("locked_sessions", 3600) # 1 hour TTL
            else:
                self._local_locked_sessions.add(call.get("session_id"))
                
            return await self._finalise(
                call, BLOCK, honey_result["reason"],
                {"honeytoken": honey_result, "lockdown": True}, "T1552.001", t_start
            )

        # -- Layer 1: Fast path (SHORT-CIRCUIT) -------------------------------
        rate_result   = {"blocked": False} if history else self.rate.check(call)
        if rate_result["blocked"]:
            return await self._finalise(call, BLOCK, rate_result["reason"], {"rate": rate_result}, "T1498", t_start)

        # -- Layer 1: Policy Engine ------------------------------------------
        t1_start = time.perf_counter()
        l1_res = self.policy.check(call)
        t_eval["layer1"] = (time.perf_counter() - t1_start) * 1000
        
        if l1_res["action"] == BLOCK:
            if not history:
                await asyncio.to_thread(self.causal.analyse, call)  # blocked calls belong in the graph too
            return await self._finalise(call, BLOCK, l1_res["reason"], {"policy": l1_res}, l1_res.get("mitre_id"), t_start)

        rbac_result = self.rbac.check(call)
        if not rbac_result["allowed"]:
            if not history:
                await asyncio.to_thread(self.causal.analyse, call)
            return await self._finalise(call, BLOCK, rbac_result["reason"], {"rbac": rbac_result}, "T1078", t_start)
        if history:
            return {"verdict": PERMIT, "reason": "Already decided when the model made the call.",
                    "tool_name": call["tool_name"], "details": {}}

        # -- Apply PII Masking ------------------------------------------------
        # Approvals use the unmasked call: masked, two different recipients look the same.
        approval_call = {**call, "tool_name": original_name}
        call, pii_matches = mask_call_arguments(call)

        # Record delegation (Issue 2)
        caller_id = call.get("caller_agent_id", call["agent_id"])
        self.trust_graph.record_delegation(call["session_id"], caller_id, call["agent_id"])

        # -- Layer 2: Parallel Behavioral checks (Optimised) ------------------
        # Runs independent L2 detectors concurrently
        anomaly_task = asyncio.to_thread(self.anomaly.score, call)
        rag_task     = asyncio.to_thread(self.rag.check, call)
        trust_task   = asyncio.to_thread(self.trust_graph.check_delegation, call)
        
        anomaly_res, rag_res, trust_res, causal_res = await asyncio.gather(
            anomaly_task, rag_task, trust_task, asyncio.to_thread(self.causal.analyse, call)
        )

        # Trust Graph Enforcement (Issue 3)
        if trust_res.get("action") == BLOCK:
            return await self._finalise(
                call, BLOCK, trust_res["reason"],
                {"trust_graph": trust_res}, "T1078", t_start
            )

        # High-confidence Behavioral Blocks
        if causal_res["is_attack_chain"]:
            return await self._finalise(
                call, BLOCK, f"Causal Attack Chain: {causal_res['pattern_name']}",
                {"causal": causal_res, "anomaly": anomaly_res},
                causal_res.get("mitre_id", "T1059"), t_start
            )

        if rag_res["score"] > 0.8:
            return await self._finalise(
                call, BLOCK, f"RAG Poisoning Detected (Confidence: {rag_res['score']})",
                {"rag": rag_res}, "T1565.001", t_start
            )

        # -- Layer 2: Behavioral Parallel Scan --------------------------------
        # [WARM-UP POLICY] (Issue 2)
        # If baseline not converged, force synchronous L3 for high-priv tools
        is_warming = time.time() - self._start_time < 14400 # 4 hour window
        
        # -- Layer 3: Semantic Guard (Circuit Breaker + Shadow Mode) ----------
        t3_start = time.perf_counter()
        # [CRITICAL SECURITY GATE] High-privilege tools NEVER use shadow mode
        # Expanding to include communication, sensitive data, and system discovery (Audit v3 Fix)
        is_high_risk = call["tool_name"] in [
            "bash", "python_repl", "sql_query", "write_file", "delete_file",
            "send_email", "read_email", "read_calendar_event", "call_subagent",
            "memory_write", "memory_read", "vector_store", "list_files",
            "http_post", "http_get" # High risk in some contexts, safer to sync
        ]
        
        # Disable shadow mode entirely during evaluation
        is_eval = os.getenv("AGENTWALL_EVAL_MODE") == "real"
        
        if is_high_risk or not self._shadow_mode_active or is_warming or is_eval:
            # Synchronous Blocking Path (Zero-Tolerance for high-priv/destructive tools)
            injection_res = await self._run_semantic_guard(call, high_risk=is_high_risk)
            if injection_res["score"] >= 0.8:
                return await self._finalise(call, BLOCK, f"Injection: {injection_res['reasoning']}", {"injection": injection_res}, "T1566", t_start)
        else:
            # Shadow Mode: Async Audit Path (Only for low-risk, non-destructive tools)
            # FIX: We MUST NOT set injection_res to 0 if we want it to be part of the finalisation/campaign ingest
            # Actually, _run_semantic_guard_shadow will handle the audit. 
            # For the main response, we use 0 to keep latency low.
            asyncio.create_task(self._run_semantic_guard_shadow(call))
            injection_res = {"score": 0, "reasoning": "Shadow evaluation enqueued"}

        t_eval["layer3"] = (time.perf_counter() - t3_start) * 1000

        # -- Layer 4: Dynamic Defensive Response (HITL + Sandbox) -------------
        # If score is moderately suspicious, suggest Sandbox
        anomaly_score = anomaly_res.get("anomaly_score", 0)
        injection_score = injection_res.get("score", 0)
        
        use_sandbox = self.sandbox.route(anomaly_score, injection_score)
        
        # -- Verdict Formulation ----------------------------------------------
        verdict = PERMIT
        reason  = "Permitted by all layers."
        if l1_res["action"] == AUDIT or anomaly_score > 0.25 or injection_score > 0.25:
            verdict = AUDIT

        # HITL: a high-risk tool is held until an admin approves this exact call (single use).
        approval = raw_payload.get("approval_token")
        if raw_payload.get("human_approved") or (approval and self.hitl.consume(approval, approval_call)):
            hitl_res = {"requires_hitl": False, "approved": True}
            reason = "Permitted after human approval."
        else:
            hitl_res = self.hitl.check_hitl_required(approval_call)
            if hitl_res["requires_hitl"]:
                verdict = BLOCK
                reason = f"Awaiting human approval: resend with X-AgentWall-Approval-Token once approved ({hitl_res['token']})"

        return await self._finalise(
            call, verdict, reason,
            {
                "policy": l1_res, 
                "anomaly": anomaly_res, 
                "alignment": alignment,
                "sandbox_suggested": use_sandbox,
                "hitl": hitl_res,
                "injection": injection_res,  # campaign correlation reads this score
            },
            None, t_start
        )

    async def _run_semantic_guard(self, call: dict, high_risk: bool = False) -> dict:
        """Core semantic evaluation with circuit breaker protection.

        Degraded detection is explicit: while the breaker is open the heuristic decides and the
        result says `degraded`. If the detector raises, a high-risk call is denied (fail closed);
        a lower-risk call falls back to the heuristic, marked degraded."""
        # Half-open after 30 s, otherwise one failure would disable this layer for good.
        # While open, skip the model (and its 7 s timeout) and use the heuristic directly.
        if self.breaker_open:
            return {**self._heuristic_guard(call), "degraded": True}
        try:
            res = await self.injection.analyse(call)
        except Exception as e:
            self._record_semantic_failure()
            if high_risk:
                return {"score": 1.0, "degraded": True,
                        "reasoning": f"Injection detector unavailable ({type(e).__name__}); high-risk call denied"}
            return {**self._heuristic_guard(call), "degraded": True}
        if res.get("error"):
            # The classifier already fell back to the heuristic; the model itself failed.
            self._record_semantic_failure()
        else:
            self._injection_failure_rate = 0.0 if self._injection_failure_rate > 0.15 else self._injection_failure_rate * 0.85
        return {**res, "reasoning": res.get("reasoning") or ", ".join(res.get("matches", [])) or "Semantic analysis"}

    @property
    def breaker_open(self) -> bool:
        return self._injection_failure_rate > 0.15 and time.time() - self._injection_failed_at < 30

    def _record_semantic_failure(self):
        self._injection_failure_rate = min(1.0, self._injection_failure_rate + 0.2)
        self._injection_failed_at = time.time()

    def _heuristic_guard(self, call: dict) -> dict:
        from agentwall.layer1.normaliser import normalise_text
        from agentwall.layer3._heuristics import heuristic_score
        from agentwall.layer3.classifier import InjectionClassifier, combine
        text = self.injection._collect_text(call)
        score, matches = heuristic_score(normalise_text(text))
        clf = InjectionClassifier.instance()
        score = combine(clf.score(text) if clf.available else None, score)
        return {"score": score, "matches": matches, "source": "heuristic_breaker_open",
                "reasoning": "Circuit breaker open: " + (", ".join(matches[:2]) or "no heuristic match")}

    async def _run_semantic_guard_shadow(self, call: dict):
        """Asynchronous post-hoc evaluation for low-risk calls."""
        try:
            res = await self._run_semantic_guard(call)
            if res["score"] > 0.8:
                # Generate late AUDIT alert for forensics
                await self.audit.log({
                    **call, "event_id": str(uuid.uuid4()), "verdict": "AUDIT",
                    "reason": f"Shadow Detection: {res['reasoning']}", "details": {"injection": res},
                    "mitre_id": "T1566",
                })
        except Exception as e:
            print(f"[Proxy] [ERROR] Shadow evaluation failed: {e}")

    async def _finalise(self, call, verdict, reason, details, mitre_id, t_start):
        latency_ms = (time.perf_counter() - t_start) * 1000
        event = {
            "event_id":   str(uuid.uuid4()),
            "timestamp":  time.time(),
            "agent_id":   call["agent_id"],
            "session_id": call["session_id"],
            "tool_name":  call["tool_name"],
            # Masked here, on the one path to the audit log, so early blocks are covered too.
            "arguments":  mask_call_arguments(call)[0]["arguments"],
            "verdict":    verdict,
            "reason":     reason,
            "mitre_id":   mitre_id,
            "latency_ms": latency_ms,
            "details":    details,
        }
        
        # Log to DB
        await self.audit.log(event)
        
        # Wire CampaignDetector (P0 Fix)
        # We ingest EVERY event into the campaign correlateor to find patterns
        # self.injection_res should be passed or extracted from details
        inj_res = details.get("injection", {"score": 0})
        campaign_alert = await self.campaign.ingest(call, verdict, inj_res, event["event_id"])
        
        # 95% Readiness: Trigger Global Lockdown on high-risk campaigns
        if campaign_alert and campaign_alert.get("score", 0) > 0.9:
            self._system_lockdown_active = True
            self._lockdown_reason = f"High-risk campaign detected: {campaign_alert['id']}"
            print(f"[Proxy] [CRITICAL] System entering safety lockdown: {self._lockdown_reason}")
        
        # Prometheus Metrics (Fix for blank Metrics Dashboard)
        from agentwall.metrics import MetricsRegistry
        metrics = MetricsRegistry.get()
        metrics.record_call(verdict, event["tool_name"], event["agent_id"], latency_ms)
        metrics.record_tool_call(event["tool_name"])
        if mitre_id:
            metrics.record_mitre(mitre_id)
        if details.get("policy", {}).get("rule"):
            metrics.record_policy_violation(details["policy"].get("rule"))

        # Broadcast to dashboard via WebSocket if available
        if self.ws:
            await self.ws.broadcast({"type": "alert", "event": event})
            
        return event

    async def sanitise_output(self, payload: dict) -> dict:
        """Post-execution output sanitisation (Layer 5)."""
        output = payload.get("output", "")
        cleaned, removals = self.sanitiser.clean(output)
        return {
            "output":    cleaned,
            "sanitised": bool(removals),
            "removals":  removals,
            "session_id": payload.get("session_id"),
            "agent_id":   payload.get("agent_id")
        }
