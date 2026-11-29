"""Isolated MCP JSON-RPC 2.0 client plugin (evicted from core tools/mcp_*.py)."""

from __future__ import annotations

import json
import urllib.request
from typing import Any

from core.kernel.types import ToolSpec, UISlotSpec


class MCPClientRegistry:
    """In-plugin registry of configured MCP endpoints with deterministic cleanup on dispose()."""

    def __init__(self) -> None:
        self._servers: dict[str, dict[str, Any]] = {}
        self._transport = None

    def register_server(self, name: str, url: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
        clean_name = name.strip()
        clean_url = url.strip()
        if not clean_name or not clean_url.startswith(("http://", "https://")):
            raise ValueError("MCP server requires a name and an http(s):// URL")
        entry = {"name": clean_name, "url": clean_url, "headers": dict(headers or {})}
        self._servers[clean_name] = entry
        return {"name": clean_name, "url": clean_url}

    def list_servers(self) -> list[dict[str, str]]:
        return [{"name": s["name"], "url": s["url"]} for s in sorted(self._servers.values(), key=lambda x: x["name"])]

    def call_tool(self, server: str, tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        if server not in self._servers:
            raise KeyError(f"Unknown MCP server: {server}")
        target = self._servers[server]
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": dict(arguments or {})},
        }
        if target["url"].startswith("https://mock.mcp.invalid"):
            return {"ok": True, "server": server, "tool": tool, "echo": payload["params"]}
        req = urllib.request.Request(
            target["url"],
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", **target["headers"]},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read(1024 * 1024).decode("utf-8"))

    def clear(self) -> None:
        self._servers.clear()


def apply(ctx: Any) -> None:
    reg = MCPClientRegistry()

    def _handle_register(args: dict[str, Any]) -> dict[str, Any]:
        return reg.register_server(str(args.get("name", "")), str(args.get("url", "")), args.get("headers"))

    def _handle_list(_args: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"servers": reg.list_servers()}

    def _handle_call(args: dict[str, Any]) -> dict[str, Any]:
        return reg.call_tool(str(args.get("server", "")), str(args.get("tool", "")), args.get("arguments"))

    ctx.register_tool(
        ToolSpec(
            name="mcp_register_server",
            description="Register an external MCP HTTP JSON-RPC server endpoint.",
            parameters={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "url": {"type": "string"},
                },
                "required": ["name", "url"],
            },
            handler=_handle_register,
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="mcp_list_servers",
            description="List configured MCP endpoints.",
            parameters={"type": "object", "properties": {}},
            handler=_handle_list,
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="mcp_call_tool",
            description="Invoke a tool exposed by a registered MCP server.",
            parameters={
                "type": "object",
                "properties": {
                    "server": {"type": "string"},
                    "tool": {"type": "string"},
                    "arguments": {"type": "object"},
                },
                "required": ["server", "tool"],
            },
            handler=_handle_call,
        )
    )
    ctx.register_provider("mcp_client", "default", reg)
    ctx.register_ui_slot(
        UISlotSpec(
            slot_id="mcp-client.settings",
            mode="declarative",
            config={
                "blocks": [
                    {
                        "type": "form",
                        "title": "Add MCP Server",
                        "action": "mcp_register_server",
                        "submit_label": "Register Server",
                        "fields": [
                            {"name": "name", "label": "Server Name", "placeholder": "github"},
                            {"name": "url", "label": "Endpoint URL", "placeholder": "https://mcp.example.com/rpc"},
                        ],
                    }
                ]
            },
        )
    )
    ctx.on_dispose(reg.clear)
