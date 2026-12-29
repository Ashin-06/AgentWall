"""
SIEM (CEF / JSONL / HTTP Webhook) & OpenTelemetry Exporters for AgentWall.

Environment configuration:
  SIEM:
    - `AGENTWALL_SIEM_WEBHOOK_URL`: HTTP endpoint receiving CEF or JSON payloads
    - `AGENTWALL_SIEM_FORMAT`:      `cef` or `json` (default: `json`)
    - `AGENTWALL_SIEM_FILE`:        Optional file path to append formatted SIEM lines
  OpenTelemetry:
    - `AGENTWALL_OTEL_ENDPOINT`:    Optional OTLP/HTTP JSON traces endpoint (e.g. http://localhost:4318/v1/traces)
    - `AGENTWALL_OTEL_FILE`:        Optional JSONL file to append emitted span records
    - `AGENTWALL_OTEL_ENABLED`:     Set to `1` to enable OpenTelemetry SDK emission when installed

When `opentelemetry` is installed, `OTelExporter` emits spans via the native OTel tracer;
otherwise it seamlessly uses the zero-dependency OTLP/JSON fallback exporter so telemetry
works in every environment without mandatory heavy dependencies.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import time
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger("agentwall.telemetry")

_VERDICT_SEVERITY = {
    "BLOCK": 8,
    "AUDIT": 5,
    "SANITISE": 4,
    "PERMIT": 1,
}


def _cef_escape_header(val: Any) -> str:
    return str(val or "").replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_escape_ext(val: Any) -> str:
    return str(val or "").replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", "\\n")


def format_cef(event: dict[str, Any]) -> str:
    """Format an AgentWall security event as a valid ArcSight CEF v0 string."""
    verdict = str(event.get("verdict") or "AUDIT").upper()
    severity = _VERDICT_SEVERITY.get(verdict, 5)
    sig_id = _cef_escape_header(event.get("owasp_asi") or event.get("mitre_id") or verdict)
    name = _cef_escape_header(f"AgentWall {verdict}: {event.get('tool_name', 'unknown')}")
    ext_pairs = [
        ("act", verdict),
        ("suser", event.get("agent_id", "default")),
        ("cs1Label", "owaspAsi"),
        ("cs1", event.get("owasp_asi", "")),
        ("cs2Label", "mitreId"),
        ("cs2", event.get("mitre_id", "")),
        ("cs3Label", "sessionId"),
        ("cs3", event.get("session_id", "")),
        ("cs4Label", "toolName"),
        ("cs4", event.get("tool_name", "")),
        ("cn1Label", "latencyMs"),
        ("cn1", f"{float(event.get('latency_ms', 0.0)):.2f}"),
        ("msg", event.get("reason", "")),
        ("externalId", event.get("event_id", "")),
    ]
    ext = " ".join(f"{k}={_cef_escape_ext(v)}" for k, v in ext_pairs if v != "")
    return f"CEF:0|AgentWall|AgentWall|2.1.0|{sig_id}|{name}|{severity}|{ext}"


def format_siem_json(event: dict[str, Any]) -> str:
    """Format an AgentWall security event as a structured JSON line for SIEM ingestion."""
    record = {
        "schema": "agentwall.siem.v1",
        "timestamp": event.get("timestamp") or time.time(),
        "event_id": event.get("event_id", ""),
        "session_id": event.get("session_id", ""),
        "agent_id": event.get("agent_id", ""),
        "tool_name": event.get("tool_name", ""),
        "verdict": event.get("verdict", ""),
        "reason": event.get("reason", ""),
        "mitre_id": event.get("mitre_id") or "",
        "owasp_asi": event.get("owasp_asi") or "",
        "latency_ms": float(event.get("latency_ms", 0.0)),
    }
    return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)


class SIEMExporter:
    """Exports AgentWall events to SIEM webhooks and/or files in CEF or JSON format."""

    def __init__(
        self,
        webhook_url: str | None = None,
        fmt: str | None = None,
        file_path: str | Path | None = None,
        timeout: float = 3.0,
    ):
        self.webhook_url = (
            webhook_url if webhook_url is not None else os.getenv("AGENTWALL_SIEM_WEBHOOK_URL", "").strip()
        )
        resolved_fmt = fmt if fmt is not None else os.getenv("AGENTWALL_SIEM_FORMAT", "json")
        self.fmt = resolved_fmt.strip().lower()
        if self.fmt not in ("cef", "json"):
            self.fmt = "json"
        env_file = os.getenv("AGENTWALL_SIEM_FILE", "").strip()
        self.file_path = Path(file_path) if file_path else (Path(env_file) if env_file else None)
        self.timeout = timeout

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url or self.file_path)

    def format_event(self, event: dict[str, Any]) -> str:
        return format_cef(event) if self.fmt == "cef" else format_siem_json(event)

    def export(self, event: dict[str, Any]) -> bool:
        if not self.enabled:
            return False
        formatted = self.format_event(event)
        ok = True
        if self.file_path is not None:
            try:
                self.file_path.parent.mkdir(parents=True, exist_ok=True)
                with self.file_path.open("a", encoding="utf-8") as fh:
                    fh.write(formatted + "\n")
            except OSError as exc:
                logger.warning("SIEM file write failed: %s", exc)
                ok = False

        if self.webhook_url:
            try:
                if self.fmt == "cef":
                    resp = httpx.post(
                        self.webhook_url,
                        content=formatted.encode("utf-8"),
                        headers={"Content-Type": "text/plain; charset=utf-8"},
                        timeout=self.timeout,
                    )
                else:
                    resp = httpx.post(
                        self.webhook_url,
                        content=formatted.encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        timeout=self.timeout,
                    )
                if not (200 <= resp.status_code < 300):
                    ok = False
            except (httpx.HTTPError, OSError) as exc:
                logger.warning("SIEM webhook delivery failed: %s", exc)
                ok = False
        return ok


def build_otel_attributes(event: dict[str, Any]) -> dict[str, Any]:
    """Build standard AgentWall OpenTelemetry span attributes."""
    return {
        "agentwall.verdict": str(event.get("verdict") or ""),
        "agentwall.tool": str(event.get("tool_name") or ""),
        "agentwall.agent_id": str(event.get("agent_id") or ""),
        "agentwall.session_id": str(event.get("session_id") or ""),
        "agentwall.mitre_id": str(event.get("mitre_id") or ""),
        "agentwall.owasp_asi": str(event.get("owasp_asi") or ""),
        "agentwall.latency_ms": float(event.get("latency_ms") or 0.0),
    }


def _to_otlp_attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": str(value)}}


def build_otlp_json_span(event: dict[str, Any], service_name: str = "agentwall") -> dict[str, Any]:
    """Build a zero-dependency OTLP/HTTP JSON trace payload for an AgentWall evaluation span."""
    attrs = build_otel_attributes(event)
    end_ns = int(time.time() * 1_000_000_000)
    dur_ns = max(1, int(float(event.get("latency_ms") or 0.0) * 1_000_000))
    start_ns = end_ns - dur_ns
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [_to_otlp_attr("service.name", service_name)],
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "agentwall.proxy", "version": "2.1.0"},
                        "spans": [
                            {
                                "traceId": secrets.token_hex(16),
                                "spanId": secrets.token_hex(8),
                                "name": f"agentwall.evaluate:{attrs['agentwall.tool']}",
                                "kind": 1,
                                "startTimeUnixNano": str(start_ns),
                                "endTimeUnixNano": str(end_ns),
                                "attributes": [_to_otlp_attr(k, v) for k, v in attrs.items()],
                                "status": {
                                    "code": 2 if attrs["agentwall.verdict"] == "BLOCK" else 1,
                                    "message": str(event.get("reason") or ""),
                                },
                            }
                        ],
                    }
                ],
            }
        ]
    }


class OTelExporter:
    """Emits OpenTelemetry spans via `opentelemetry` SDK if installed, or OTLP/JSON fallback."""

    def __init__(
        self,
        endpoint: str | None = None,
        file_path: str | Path | None = None,
        service_name: str = "agentwall",
        timeout: float = 3.0,
    ):
        self.endpoint = endpoint if endpoint is not None else os.getenv("AGENTWALL_OTEL_ENDPOINT", "").strip()
        env_file = os.getenv("AGENTWALL_OTEL_FILE", "").strip()
        self.file_path = Path(file_path) if file_path else (Path(env_file) if env_file else None)
        self.service_name = service_name
        self.timeout = timeout
        self.sdk_enabled = os.getenv("AGENTWALL_OTEL_ENABLED", "0").strip().lower() in ("1", "true", "yes")
        self.recorded_spans: list[dict[str, Any]] = []

    @property
    def enabled(self) -> bool:
        return bool(self.endpoint or self.file_path or self.sdk_enabled)

    def _emit_native_sdk(self, event: dict[str, Any], attrs: dict[str, Any]) -> bool:
        try:
            from opentelemetry import trace
        except ImportError:
            return False
        tracer = trace.get_tracer("agentwall.proxy", "2.1.0")
        with tracer.start_as_current_span(f"agentwall.evaluate:{attrs['agentwall.tool']}") as span:
            for k, v in attrs.items():
                span.set_attribute(k, v)
        return True

    def export(self, event: dict[str, Any]) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        attrs = build_otel_attributes(event)
        if self.sdk_enabled:
            self._emit_native_sdk(event, attrs)

        otlp_payload = build_otlp_json_span(event, service_name=self.service_name)
        self.recorded_spans.append(otlp_payload)
        if len(self.recorded_spans) > 1000:
            self.recorded_spans = self.recorded_spans[-500:]

        if self.file_path is not None:
            try:
                self.file_path.parent.mkdir(parents=True, exist_ok=True)
                with self.file_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(otlp_payload, separators=(",", ":")) + "\n")
            except OSError as exc:
                logger.warning("OTel span file write failed: %s", exc)

        if self.endpoint:
            try:
                httpx.post(
                    self.endpoint,
                    json=otlp_payload,
                    headers={"Content-Type": "application/json"},
                    timeout=self.timeout,
                )
            except (httpx.HTTPError, OSError) as exc:
                logger.warning("OTLP HTTP export failed: %s", exc)

        return otlp_payload


def emit_event_telemetry(event: dict[str, Any]) -> None:
    """Fast-path dispatch to configured SIEM and OpenTelemetry exporters."""
    siem = SIEMExporter()
    if siem.enabled:
        siem.export(event)
    otel = OTelExporter()
    if otel.enabled:
        otel.export(event)
