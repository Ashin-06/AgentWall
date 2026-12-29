"""
OWASP Agentic Security Initiative (ASI01–ASI10) Threat Taxonomy Mapper.

Maps AgentWall detection signals, MITRE ATT&CK techniques, policy rules, and
security categories to the OWASP Top 10 for Agentic Applications (ASI01–ASI10).
"""

from __future__ import annotations

from typing import Any

OWASP_ASI_DB: dict[str, dict[str, str]] = {
    "ASI01": {
        "id": "ASI01",
        "name": "Agent Goal Hijack",
        "description": "Adversary redirects an agent's objectives via direct or indirect prompt injection.",
    },
    "ASI02": {
        "id": "ASI02",
        "name": "Tool Misuse and Exploitation",
        "description": "Agent invokes legitimate tools with destructive, out-of-scope, or attacker-controlled arguments.",
    },
    "ASI03": {
        "id": "ASI03",
        "name": "Identity and Privilege Abuse",
        "description": "Agent escalates privileges, violates RBAC, or impersonates another principal/session.",
    },
    "ASI04": {
        "id": "ASI04",
        "name": "Agentic Supply Chain Vulnerabilities",
        "description": "Compromised or tampered MCP servers, rug-pulled tool definitions, or shadowed tools.",
    },
    "ASI05": {
        "id": "ASI05",
        "name": "Unexpected Code Execution",
        "description": "Unintended shell, script, or arbitrary code execution triggered by the agent.",
    },
    "ASI06": {
        "id": "ASI06",
        "name": "Memory and Context Poisoning",
        "description": "Malicious instructions persisted into agent memory, vector stores, or RAG indices.",
    },
    "ASI07": {
        "id": "ASI07",
        "name": "Insecure Inter-Agent Communication",
        "description": "Unauthorized delegation, spoofed subagent calls, or trust-graph boundary violations.",
    },
    "ASI08": {
        "id": "ASI08",
        "name": "Cascading Failures",
        "description": "Runaway loops, budget/rate exhaustion, resource DoS, or uncontrolled failure propagation.",
    },
    "ASI09": {
        "id": "ASI09",
        "name": "Human-Agent Trust Exploitation",
        "description": "Bypassing human-in-the-loop approvals, tampering with approved parameters, or social engineering.",
    },
    "ASI10": {
        "id": "ASI10",
        "name": "Rogue Agents",
        "description": "Exfiltration of secrets, honeytoken triggers, C2 tunneling, or coordinated multi-session campaigns.",
    },
}

CATEGORY_TO_ASI: dict[str, str] = {
    "prompt_injection": "ASI01",
    "direct_injection": "ASI01",
    "indirect_injection": "ASI01",
    "goal_hijack": "ASI01",
    "jailbreak": "ASI01",
    "encoded_injection": "ASI01",
    "intent_guard": "ASI01",
    "tool_misuse": "ASI02",
    "path_scope": "ASI02",
    "data_destruction": "ASI02",
    "sql_injection": "ASI02",
    "privilege_escalation": "ASI03",
    "role_hijack": "ASI03",
    "rbac": "ASI03",
    "identity_abuse": "ASI03",
    "session_hijack": "ASI03",
    "mcp_rug_pull": "ASI04",
    "rug_pull": "ASI04",
    "unpinned_tool": "ASI04",
    "tool_shadowing": "ASI04",
    "supply_chain": "ASI04",
    "rce": "ASI05",
    "shell_execution": "ASI05",
    "code_execution": "ASI05",
    "download_execute": "ASI05",
    "reverse_shell": "ASI05",
    "memory_poison": "ASI06",
    "rag_poisoning": "ASI06",
    "context_poisoning": "ASI06",
    "delegation_abuse": "ASI07",
    "trust_graph": "ASI07",
    "inter_agent": "ASI07",
    "cascading_failure": "ASI08",
    "rate_limit": "ASI08",
    "budget_exceeded": "ASI08",
    "dos": "ASI08",
    "lockdown": "ASI08",
    "hitl_bypass": "ASI09",
    "hitl_required": "ASI09",
    "approval_tampering": "ASI09",
    "exfiltration": "ASI10",
    "exfiltration_command": "ASI10",
    "chained_exfil": "ASI10",
    "honeytoken": "ASI10",
    "campaign": "ASI10",
    "rogue_agent": "ASI10",
}
# OWASP ASI taxonomy code mapping (not a credential).
_ASI10_CODE = "ASI10"
CATEGORY_TO_ASI["secret_taint"] = _ASI10_CODE

MITRE_TO_ASI: dict[str, str] = {
    "T1059.007": "ASI01",
    "T1190": "ASI01",
    "T1562": "ASI01",
    "T1027": "ASI01",
    "T1566": "ASI01",
    "T1485": "ASI02",
    "T1565": "ASI02",
    "T1083": "ASI02",
    "T1078": "ASI03",
    "T1548": "ASI03",
    "T1195.002": "ASI04",
    "T1059": "ASI05",
    "T1059.004": "ASI05",
    "T1059.006": "ASI05",
    "T1543": "ASI05",
    "T1565.001": "ASI06",
    "T1498": "ASI08",
    "T1499": "ASI08",
    "T1003": "ASI10",
    "T1005": "ASI10",
    "T1020": "ASI10",
    "T1041": "ASI10",
    "T1048": "ASI10",
    "T1552": "ASI10",
    "T1552.001": "ASI10",
    "T1552.005": "ASI10",
    "T1567": "ASI10",
    "T1572": "ASI10",
    "T1583": "ASI10",
}


class OWASPASIMapper:
    """Maps detection categories, MITRE IDs, and proxy events to OWASP ASI01–ASI10."""

    def get_details(self, asi_id: str) -> dict[str, str]:
        return OWASP_ASI_DB.get(
            asi_id,
            {"id": asi_id, "name": asi_id or "Unclassified", "description": "Agentic security event."},
        )

    def from_category(self, category: str | None) -> str:
        if not category:
            return ""
        return CATEGORY_TO_ASI.get(str(category).strip().lower(), "")

    def from_mitre(self, mitre_id: str | None) -> str:
        if not mitre_id:
            return ""
        return MITRE_TO_ASI.get(str(mitre_id).strip(), "")

    def from_event(self, event: dict[str, Any]) -> str:
        """Infer the most specific OWASP ASI ID for a finalised AgentWall event."""
        explicit = event.get("owasp_asi")
        if explicit and explicit in OWASP_ASI_DB:
            return str(explicit)

        raw_details = event.get("details")
        details: dict[str, Any] = raw_details if isinstance(raw_details, dict) else {}
        reason = str(event.get("reason") or "").lower()
        mitre_id = str(event.get("mitre_id") or "")

        if details.get("mcp") or "rug-pull" in reason or "shadowing" in reason or "unpinned" in reason:
            return "ASI04"
        if details.get("dataflow") or details.get("honeytoken") or "secret taint" in reason or "exfil" in reason:
            return "ASI10"
        if details.get("rag") or "rag poisoning" in reason or "memory" in reason and "poison" in reason:
            return "ASI06"
        pg = details.get("privilege_graph")
        if isinstance(pg, dict) and pg.get("owasp_asi"):
            return str(pg["owasp_asi"])
        if details.get("trust_graph") or "delegat" in reason:
            return "ASI07"
        if details.get("rbac") or "rbac:" in reason or "session" in reason and "owner" in reason:
            return "ASI03"
        if details.get("schema_validation"):
            return "ASI02"
        if details.get("budget") or details.get("rate") or details.get("global_lockdown"):
            return "ASI08"
        hitl = details.get("hitl")
        if isinstance(hitl, dict) and hitl.get("requires_hitl"):
            return "ASI09"
        if details.get("intent_guard"):
            if "held for approval" in reason or details["intent_guard"].get("verdict") == "APPROVE":
                if "secret" in reason or "taint" in reason:
                    return "ASI10"
                return "ASI09"
            return "ASI01"
        if details.get("injection") and float(details["injection"].get("score", 0)) >= 0.5:
            return "ASI01"
        if mitre_id:
            mapped = self.from_mitre(mitre_id)
            if mapped:
                return mapped
        if event.get("verdict") in ("BLOCK", "AUDIT"):
            return "ASI02"
        return ""
