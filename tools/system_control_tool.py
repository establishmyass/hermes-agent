"""Transport and trusted caller context for the external system-control service."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Protocol

from tools.registry import invalidate_check_fn_cache, registry, tool_error, tool_result


class SystemControlClient(Protocol):
    def invoke(
        self, method: str, params: dict[str, Any], *, actor_user_id: str, actor_role: str,
        workspace_id: str, approval_id: str | None = None,
    ) -> dict[str, Any]: ...


@dataclass(frozen=True)
class _Caller:
    actor_user_id: str
    actor_role: str
    workspace_id: str
    approval_id: str | None


_client: SystemControlClient | None = None
_caller: ContextVar[_Caller | None] = ContextVar("system_control_caller", default=None)


def set_system_control_client(client: SystemControlClient | None) -> None:
    """Install or unbind the process-wide service transport."""
    global _client
    _client = client
    invalidate_check_fn_cache()


@contextmanager
def bind_system_control_actor(*, actor_user_id: str, actor_role: str, workspace_id: str,
                              approval_id: str | None = None):
    """Bind the authenticated server request before dispatching model tool calls."""
    if not all(isinstance(field, str) and field.strip() for field in (actor_user_id, actor_role, workspace_id)):
        raise ValueError("System control requires an actor, role, and workspace.")
    token = _caller.set(_Caller(actor_user_id, actor_role, workspace_id, approval_id))
    try:
        yield
    finally:
        _caller.reset(token)


def vps_control(args: dict) -> str:
    client = _client
    if client is None:
        return tool_error("System control service is unavailable.", success=False)
    caller = _caller.get()
    if caller is None:
        return tool_error("System control requires an authenticated workspace.", success=False)
    if not isinstance(args, dict) or args.keys() - {"method", "params"}:
        return tool_error("Unexpected system control arguments.", success=False)
    method, params = args.get("method"), args.get("params", {})
    if not isinstance(method, str) or not method.strip() or not isinstance(params, dict):
        return tool_error("Expected a method name and an object of parameters.", success=False)
    if params.keys() & {"actor_user_id", "actor_role", "workspace_id", "approval_id"}:
        return tool_error("System control identity and approval are supplied by the server.", success=False)
    try:
        return tool_result(client.invoke(method, params, actor_user_id=caller.actor_user_id,
                                         actor_role=caller.actor_role, workspace_id=caller.workspace_id,
                                         approval_id=caller.approval_id))
    except Exception:
        return tool_error("System control request failed.", success=False)


registry.register(
    name="vps_control", toolset="system_control", handler=vps_control, check_fn=lambda: _client is not None,
    schema={"name": "vps_control", "description": "Invoke a method on the configured local system-control service.",
            "parameters": {"type": "object", "properties": {"method": {"type": "string"}, "params": {"type": "object"}},
                           "required": ["method"], "additionalProperties": False}},
)
