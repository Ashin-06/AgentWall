"""
HITL Approval Webhook Notifiers (Slack & Telegram).

Configured via environment variables:
  - Slack:    `AGENTWALL_SLACK_WEBHOOK_URL`
  - Telegram: `AGENTWALL_TELEGRAM_BOT_TOKEN` + `AGENTWALL_TELEGRAM_CHAT_ID`
  - Optional: `AGENTWALL_PUBLIC_URL` (base URL used for approve/deny action links, default http://127.0.0.1:8000)
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx

logger = logging.getLogger("agentwall.hitl.notifiers")


@dataclass
class ApprovalNotification:
    token: str
    agent_id: str
    session_id: str
    tool_name: str
    reason: str
    arg_hash: str
    expires_at: float
    base_url: str = "http://127.0.0.1:8000"

    @property
    def approve_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/api/hitl/{self.token}/approve"

    @property
    def deny_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/api/hitl/{self.token}/deny"

    @property
    def expires_iso(self) -> str:
        return datetime.fromtimestamp(self.expires_at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SlackApprovalNotifier:
    """Delivers structured HITL approval requests to a Slack Incoming Webhook."""

    def __init__(self, webhook_url: str, *, timeout: float = 5.0):
        self.webhook_url = webhook_url
        self.timeout = timeout

    def build_payload(self, notif: ApprovalNotification) -> dict[str, Any]:
        hash_prefix = notif.arg_hash[:16]
        text = (
            f"[AgentWall Approval Required] agent={notif.agent_id} tool={notif.tool_name} "
            f"arg_hash={hash_prefix} expires={notif.expires_iso}"
        )
        return {
            "text": text,
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": "AgentWall: Human Approval Required"},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Agent:*\n`{notif.agent_id}`"},
                        {"type": "mrkdwn", "text": f"*Tool:*\n`{notif.tool_name}`"},
                        {"type": "mrkdwn", "text": f"*Arg Hash:*\n`{hash_prefix}`"},
                        {"type": "mrkdwn", "text": f"*Expires (UTC):*\n`{notif.expires_iso}`"},
                    ],
                },
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"*Reason:*\n{notif.reason}"},
                },
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "style": "primary",
                            "text": {"type": "plain_text", "text": "Approve (Single-Use)"},
                            "url": notif.approve_url,
                            "value": f"approve:{notif.token}",
                        },
                        {
                            "type": "button",
                            "style": "danger",
                            "text": {"type": "plain_text", "text": "Deny"},
                            "url": notif.deny_url,
                            "value": f"deny:{notif.token}",
                        },
                    ],
                },
            ],
        }

    def send(self, notif: ApprovalNotification) -> bool:
        payload = self.build_payload(notif)
        resp = httpx.post(self.webhook_url, json=payload, timeout=self.timeout)
        return 200 <= resp.status_code < 300


class TelegramApprovalNotifier:
    """Delivers structured HITL approval requests via the Telegram Bot API."""

    def __init__(self, bot_token: str, chat_id: str, *, timeout: float = 5.0):
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.timeout = timeout

    @property
    def api_url(self) -> str:
        return f"https://api.telegram.org/bot{self.bot_token}/sendMessage"

    def build_payload(self, notif: ApprovalNotification) -> dict[str, Any]:
        hash_prefix = notif.arg_hash[:16]
        text = (
            "*AgentWall Approval Required*\n"
            f"• *Agent:* `{notif.agent_id}`\n"
            f"• *Tool:* `{notif.tool_name}`\n"
            f"• *Reason:* {notif.reason}\n"
            f"• *Arg Hash:* `{hash_prefix}`\n"
            f"• *Expires (UTC):* `{notif.expires_iso}`\n"
            f"• *Approve:* {notif.approve_url}\n"
            f"• *Deny:* {notif.deny_url}"
        )
        return {
            "chat_id": self.chat_id,
            "text": text,
            "parse_mode": "Markdown",
            "reply_markup": {
                "inline_keyboard": [
                    [
                        {"text": "Approve", "callback_data": f"approve:{notif.token}"},
                        {"text": "Deny", "callback_data": f"deny:{notif.token}"},
                    ]
                ]
            },
        }

    def send(self, notif: ApprovalNotification) -> bool:
        payload = self.build_payload(notif)
        resp = httpx.post(self.api_url, json=payload, timeout=self.timeout)
        return 200 <= resp.status_code < 300


def configured_notifiers() -> list[SlackApprovalNotifier | TelegramApprovalNotifier]:
    """Instantiate Slack / Telegram notifiers configured via environment variables."""
    out: list[SlackApprovalNotifier | TelegramApprovalNotifier] = []
    slack_url = os.getenv("AGENTWALL_SLACK_WEBHOOK_URL", "").strip()
    if slack_url:
        out.append(SlackApprovalNotifier(slack_url))
    tg_token = os.getenv("AGENTWALL_TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = os.getenv("AGENTWALL_TELEGRAM_CHAT_ID", "").strip()
    if tg_token and tg_chat:
        out.append(TelegramApprovalNotifier(tg_token, tg_chat))
    return out


def dispatch_approval_notifications(
    notif: ApprovalNotification,
    notifiers: list[Any] | None = None,
) -> int:
    """Deliver approval notification to all configured/registered notifiers without crashing callers."""
    targets = list(notifiers) if notifiers is not None else configured_notifiers()
    sent = 0
    for notifier in targets:
        try:
            if notifier.send(notif):
                sent += 1
        except (httpx.HTTPError, OSError, ValueError, RuntimeError) as exc:
            logger.warning("HITL notifier %s failed: %s", type(notifier).__name__, exc)
    return sent
