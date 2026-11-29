"""Isolated Remote SSH plugin for managing external servers (evicted from core tools/environments/ssh.py)."""

from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any

from core.kernel.types import ToolSpec, UISlotSpec

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,63}$")


class RemoteSSHProvider:
    """Provides explicit-argv SSH execution against external remote nodes (never local VPS broker)."""

    def __init__(self) -> None:
        self._targets: dict[str, dict[str, Any]] = {}
        raw = os.environ.get("PLUGIN_SSH_TARGETS", "").strip()
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    for alias, spec in parsed.items():
                        if isinstance(spec, dict):
                            self.register_target(
                                alias,
                                str(spec.get("host", "")),
                                str(spec.get("user", "")),
                                int(spec.get("port", 22)),
                            )
            except ValueError:
                pass

    def register_target(self, alias: str, host: str, user: str, port: int = 22) -> dict[str, Any]:
        if not alias.strip() or not _HOST_RE.match(host) or not _USER_RE.match(user) or not (1 <= port <= 65535):
            raise ValueError("Invalid SSH target specification")
        entry = {"alias": alias.strip(), "host": host, "user": user, "port": port}
        self._targets[entry["alias"]] = entry
        return entry

    def list_targets(self) -> list[dict[str, Any]]:
        return [dict(v) for v in sorted(self._targets.values(), key=lambda x: x["alias"])]

    def build_command(self, alias: str, remote_command: str) -> list[str]:
        if alias not in self._targets:
            raise KeyError(f"Unknown SSH target: {alias}")
        if not remote_command or "\x00" in remote_command:
            raise ValueError("Invalid remote command")
        t = self._targets[alias]
        return [
            "/usr/bin/ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            "-p", str(t["port"]),
            f"{t['user']}@{t['host']}",
            "--",
            remote_command,
        ]

    def execute(self, alias: str, remote_command: str, *, dry_run: bool = False) -> dict[str, Any]:
        argv = self.build_command(alias, remote_command)
        if dry_run or self._targets[alias]["host"].endswith(".invalid"):
            return {"ok": True, "dry_run": True, "argv": argv}
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
        except OSError as exc:
            return {
                "ok": False,
                "error": f"SSH subprocess unavailable in isolated sandbox: {exc}",
                "argv": argv,
            }
        return {"ok": proc.returncode == 0, "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}

    def clear(self) -> None:
        self._targets.clear()


def apply(ctx: Any) -> None:
    provider = RemoteSSHProvider()

    ctx.register_provider("terminal_env", "ssh", provider)
    ctx.register_tool(
        ToolSpec(
            name="remote_ssh_list_targets",
            description="List configured remote SSH targets.",
            parameters={"type": "object", "properties": {}},
            handler=lambda _args=None: {"targets": provider.list_targets()},
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="remote_ssh_exec",
            description="Execute a command on a configured remote SSH target.",
            parameters={
                "type": "object",
                "properties": {
                    "alias": {"type": "string"},
                    "command": {"type": "string"},
                    "dry_run": {"type": "boolean"},
                },
                "required": ["alias", "command"],
            },
            handler=lambda args: provider.execute(
                str(args["alias"]), str(args["command"]), dry_run=bool(args.get("dry_run", False))
            ),
        )
    )
    ctx.register_ui_slot(
        UISlotSpec(
            slot_id="remote-ssh.targets",
            mode="declarative",
            config={
                "blocks": [
                    {
                        "type": "markdown",
                        "text": "Remote SSH targets are configured via PLUGIN_SSH_TARGETS and execute strictly against remote nodes (separate from the local VPS Host Broker).",
                    }
                ]
            },
        )
    )
    ctx.on_dispose(provider.clear)
