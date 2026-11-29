"""Minimal isolated Telegram channel plugin (webhook intake + outbound hook + declarative UI)."""

from __future__ import annotations

import os
from typing import Any

from core.kernel.types import RouteSpec, ToolSpec, UISlotSpec


class TelegramBridge:
    def __init__(self) -> None:
        self._token = os.environ.get("PLUGIN_TELEGRAM_BOT_TOKEN", "")
        self.inbound_messages: list[dict[str, Any]] = []
        self.outbound_messages: list[dict[str, Any]] = []

    def handle_webhook(self, update: dict[str, Any]) -> dict[str, Any]:
        msg = update.get("message") if isinstance(update, dict) else None
        if not isinstance(msg, dict):
            return {"ok": True, "ignored": True}
        chat = msg.get("chat") or {}
        record = {
            "chat_id": str(chat.get("id", "")),
            "text": str(msg.get("text", "")),
            "from": str((msg.get("from") or {}).get("username", "unknown")),
        }
        self.inbound_messages.append(record)
        return {"ok": True, "received": record}

    def send_message(self, chat_id: str, text: str) -> dict[str, Any]:
        if not self._token:
            raise PermissionError("PLUGIN_TELEGRAM_BOT_TOKEN is not configured")
        if not chat_id or not text:
            raise ValueError("chat_id and text are required")
        item = {"chat_id": str(chat_id), "text": str(text), "token_configured": True}
        self.outbound_messages.append(item)
        return {"ok": True, "queued": item}

    def clear(self) -> None:
        self._token = ""
        self.inbound_messages.clear()
        self.outbound_messages.clear()


def apply(ctx: Any) -> None:
    bridge = TelegramBridge()

    ctx.register_tool(
        ToolSpec(
            name="telegram_send_message",
            description="Send a message to a Telegram chat via the isolated Telegram channel plugin.",
            parameters={
                "type": "object",
                "properties": {
                    "chat_id": {"type": "string"},
                    "text": {"type": "string"},
                },
                "required": ["chat_id", "text"],
            },
            handler=lambda args: bridge.send_message(str(args["chat_id"]), str(args["text"])),
        )
    )
    ctx.register_route(
        RouteSpec(
            path="/api/plugins/deify.channel-telegram/webhook",
            method="POST",
            handler=bridge.handle_webhook,
        )
    )
    ctx.on(
        "channel.outbound",
        lambda channel="", chat_id="", text="": (
            bridge.send_message(chat_id, text) if channel == "telegram" and chat_id and text else None
        ),
    )
    ctx.register_ui_slot(
        UISlotSpec(
            slot_id="channel-telegram.settings",
            mode="declarative",
            config={
                "blocks": [
                    {
                        "type": "metric_card",
                        "label": "Telegram Channel",
                        "value": "Isolated Webhook Ready",
                        "subtitle": "Route: POST /api/plugins/deify.channel-telegram/webhook",
                    },
                    {
                        "type": "form",
                        "title": "Send Test Message",
                        "action": "telegram_send_message",
                        "submit_label": "Send",
                        "fields": [
                            {"name": "chat_id", "label": "Chat ID", "placeholder": "123456789"},
                            {"name": "text", "label": "Message", "placeholder": "Hello from Deified Hermes"},
                        ],
                    },
                ]
            },
        )
    )
    ctx.on_dispose(bridge.clear)
