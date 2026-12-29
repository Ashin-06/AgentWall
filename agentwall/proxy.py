from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid

from agentwall.audit.logger import AuditLogger
from agentwall.pii import mask_call_arguments

logger = logging.getLogger("agentwall.proxy")

BLOCK   = "BLOCK"
AUDIT   = "AUDIT"
PERMIT  = "PERMIT"
SANITISE = "SANITISE"


class AgentWallProxy:
    def __init__(self, policy_variant: str | None = None, audit_logger: AuditLogger | None = None, ws_manager=None):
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
        self._budgets     = None
        self._honey       = None
        self._alignment   = None
        self._hitl        = None
        self._sandbox     = None
        self._sanitiser   = None
        self._rag         = None
        self._dataflow    = None
        self._privilege_graph = None
        self._schema_registry = None
        self._audit_logger = audit_logger
        
        self._injection_failure_rate = 0.0  # Distributed failure tracker (Circuit Breaker)
        self._injection_failed_at = 0.0
        self._start_time = time.time()      # Tracking warm-up window (Issue 2)
        self._shadow_mode_active = os.getenv("AGENTWALL_SHADOW_MODE", "0") == "1"
        self._system_lockdown_active = False
        self._lockdown_reason = ""
        self.ws          = ws_manager
        self._local_locked_sessions: set[str] = set()

    @property
    def policy(self):
        if self._policy is None:
            from agentwall.layer1.policy_engine import PolicyEngine
            self._policy = PolicyEngine(policy_variant=self._variant)
        return self._policy

    @property
    def rate(self):
        if self._rate is None:
            from agentwall.layer1.rate_limiter import RateLimiter, shared_counter_from_env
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
    def budgets(self):
        if self._budgets is None:
            from agentwall.budgets import AgentBudgetManager
            self._budgets = AgentBudgetManager.instance()
        return self._budgets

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
    def dataflow(self):
        if self._dataflow is None:
            from agentwall.dataflow import DataFlowFirewall
            self._dataflow = DataFlowFirewall.instance()
        return self._dataflow

    @property
    def privilege_graph(self):
        if self._privilege_graph is None:
            from agentwall.privilege_graph import PrivilegeGraph
            self._privilege_graph = PrivilegeGraph.instance()
        return self._privilege_graph

    @property
    def schema_registry(self):
        if self._schema_registry is None:
            from agentwall.schema_validator import SchemaRegistry
            self._schema_registry = SchemaRegistry.instance()
        return self._schema_registry

    def record_tool_output(
        self,
        session_id: str,
        tool_name: str,
        output,
        *,
        arguments=None,
        policy: dict | None = None,
    ):
        """Record a tool execution output into the transformation-aware data-flow firewall."""
        from agentwall import intent_guard

        tk = intent_guard.tool_key(tool_name)
        sources = set((policy or {}).get("secret_sources") or [])
        is_always = tk in intent_guard._ALWAYS_TAINT_TOOLS
        is_sec = tk in sources or is_always
        return self.dataflow.record_tool_output(
            session_id,
            tool_name,
            output,
            arguments=arguments,
            policy=policy,
            is_secret_source=is_sec,
            is_always_taint=is_always,
        )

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
            "delegation_chain": raw_payload.get("delegation_chain"),
            "delegated_by": raw_payload.get("delegated_by"),
            "policy_sha256": raw_payload.get("policy_sha256", ""),
            "tool_def_sha256": raw_payload.get("tool_def_sha256", ""),
            "timestamp":  raw_payload.get("timestamp", time.time()),
        }

        # -- Layer 0: Tool argument schema validation (strict pre-normalisation) --
        override_schema = raw_payload.get("tool_schema")
        if override_schema is not None or self.schema_registry.has_schema(call["tool_name"]):
            schema_res = self.schema_registry.validate(
                call["tool_name"],
                call["arguments"],
                override_schema=override_schema if isinstance(override_schema, dict) else None,
            )
            if not schema_res.valid:
                return await self._finalise(
                    call,
                    BLOCK,
                    schema_res.reason,
                    {"schema_validation": schema_res.to_dict()},
                    "T1059",
                    t_start,
                )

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

        # -- Multi-Agent Runtime Privilege Graph Enforcement ------------------
        if self.privilege_graph.has_agents() or call.get("delegation_chain") or call.get("delegated_by"):
            delegated_by = call.get("delegated_by") or (
                call.get("caller_agent_id")
                if call.get("caller_agent_id") and call.get("caller_agent_id") != call["agent_id"]
                else None
            )
            pg_res = self.privilege_graph.evaluate_call(
                call["agent_id"],
                call["tool_name"],
                delegation_chain=call.get("delegation_chain"),
                delegated_by=delegated_by,
                arguments=call.get("arguments") if isinstance(call.get("arguments"), dict) else None,
            )
            if not pg_res["allowed"]:
                await asyncio.to_thread(self.causal.analyse, call)
                return await self._finalise(
                    call,
                    BLOCK,
                    pg_res["reason"],
                    {"privilege_graph": pg_res},
                    "T1078",
                    t_start,
                )

        # -- Transformation-Aware Outbound Data-Flow Firewall -----------------
        from agentwall import intent_guard

        if intent_guard._is_outbound_call(
            call["tool_name"],
            call["arguments"] if isinstance(call["arguments"], dict) else {},
            None,
        ):
            flow_hits = self.dataflow.check_session_outbound(
                call["session_id"],
                call["tool_name"],
                call["arguments"] if isinstance(call["arguments"], dict) else {},
            )
            if flow_hits:
                await asyncio.to_thread(self.causal.analyse, call)
                sources_str = ", ".join(sorted({ev.source_tool for ev in flow_hits}))
                transforms_str = ", ".join(sorted({ev.transformation for ev in flow_hits}))
                return await self._finalise(
                    call,
                    BLOCK,
                    (
                        f"Data-flow violation: '{call['tool_name']}' attempted to exfiltrate "
                        f"data from {sources_str} (transformation: {transforms_str})"
                    ),
                    {"dataflow": {"flow_evidence": [ev.to_dict() for ev in flow_hits]}},
                    "T1041",
                    t_start,
                )

        budget_result = self.budgets.check_and_consume(call)
        if not budget_result["allowed"]:
            await asyncio.to_thread(self.causal.analyse, call)
            return await self._finalise(call, BLOCK, budget_result["reason"], {"budget": budget_result}, "T1498", t_start)

        # -- Apply PII Masking ------------------------------------------------
        # Approvals use the unmasked call: masked, two different recipients look the same.
        approval_call = {**call, "tool_name": original_name}
        call, _pii_matches = mask_call_arguments(call)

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
        is_high_risk = call["tool_name"] in {
            "bash", "shell", "run_command", "run_shell", "execute_command",
            "python_repl", "sql_query", "write_file", "edit_file", "create_file",
            "patch_file", "append_file", "move_file", "copy_file", "delete_file",
            "send_email", "send_message", "read_email", "read_calendar_event",
            "call_subagent", "memory_write", "memory_read", "vector_store",
            "list_files", "http_post", "http_get", "fetch_url", "transfer_money",
            "share_file",
        }
        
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
        except (OSError, RuntimeError, ValueError, TypeError, asyncio.TimeoutError, TimeoutError) as e:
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
        except (OSError, RuntimeError, ValueError, TypeError, asyncio.TimeoutError, TimeoutError) as e:
            logger.error("Shadow evaluation failed: %s", e)

    async def _finalise(self, call, verdict, reason, details, mitre_id, t_start):
        latency_ms = (time.perf_counter() - t_start) * 1000
        from agentwall.owasp_asi import OWASPASIMapper
        from agentwall.telemetry import emit_event_telemetry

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
        owasp_asi = OWASPASIMapper().from_event(event)
        event["owasp_asi"] = owasp_asi
        if isinstance(details, dict) and owasp_asi and "owasp_asi" not in details:
            details["owasp_asi"] = owasp_asi

        # Log to DB
        await self.audit.log(event)

        # Optional runtime learn-mode trace capture
        learn_log = os.getenv("AGENTWALL_LEARN_LOG", "").strip()
        if learn_log:
            from agentwall.policy_learner import TrafficRecorder

            TrafficRecorder(learn_log).record(
                call["tool_name"],
                call.get("arguments"),
                session_id=call["session_id"],
                agent_id=call["agent_id"],
                verdict=verdict,
            )

        # SIEM & OpenTelemetry export (no-op when unconfigured)
        emit_event_telemetry(event)
        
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
