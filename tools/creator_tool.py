"""Agent-callable Creator Mode tools (plugin_create_stage, plugin_test_stage, plugin_submit_for_approval)."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from core.kernel.creator import CreatorManager
from tools.registry import invalidate_check_fn_cache, registry, tool_error, tool_result


@dataclass(frozen=True)
class _CreatorActor:
    actor_user_id: str
    actor_role: str
    auto_approve_authorized: bool = False


_manager: CreatorManager | None = None
_actor: ContextVar[_CreatorActor | None] = ContextVar("creator_mode_actor", default=None)


def set_creator_manager(manager: CreatorManager | None) -> None:
    global _manager
    _manager = manager
    invalidate_check_fn_cache()


@contextmanager
def bind_creator_actor(*, actor_user_id: str, actor_role: str, auto_approve_authorized: bool = False):
    if actor_role != "owner" and auto_approve_authorized:
        raise PermissionError("Only Owner sessions may authorize zero-privilege auto-approve")
    token = _actor.set(_CreatorActor(actor_user_id, actor_role, auto_approve_authorized))
    try:
        yield
    finally:
        _actor.reset(token)


def _require_context() -> tuple[CreatorManager, _CreatorActor]:
    if _manager is None:
        raise RuntimeError("Creator Mode manager is not configured.")
    actor = _actor.get()
    if actor is None or actor.actor_role == "viewer":
        raise PermissionError("Creator Mode requires an authenticated Member or Owner.")
    return _manager, actor


def plugin_create_stage(args: dict[str, Any]) -> str:
    try:
        manager, _ = _require_context()
        rec = manager.stage_plugin(
            str(args["plugin_id"]),
            str(args["rev"]),
            dict(args["files"]),
        )
        return tool_result(rec.to_dict())
    except Exception as exc:
        return tool_error(str(exc), success=False)


def plugin_test_stage(args: dict[str, Any]) -> str:
    try:
        manager, _ = _require_context()
        rec = manager.test_stage(str(args["plugin_id"]), str(args["rev"]))
        return tool_result(rec.to_dict())
    except Exception as exc:
        return tool_error(str(exc), success=False)


def plugin_submit_for_approval(args: dict[str, Any]) -> str:
    try:
        manager, actor = _require_context()
        rec = manager.submit_for_approval(
            str(args["plugin_id"]),
            str(args["rev"]),
            auto_approve_authorized_by_owner=actor.auto_approve_authorized,
            actor_role=actor.actor_role,
        )
        return tool_result(rec.to_dict())
    except Exception as exc:
        return tool_error(str(exc), success=False)


registry.register(
    name="plugin_create_stage",
    toolset="creator",
    handler=plugin_create_stage,
    check_fn=lambda: _manager is not None,
    schema={
        "name": "plugin_create_stage",
        "description": "Stage plugin source files under .staging/<plugin_id>/<rev>/ without touching the live runtime.",
        "parameters": {
            "type": "object",
            "properties": {
                "plugin_id": {"type": "string"},
                "rev": {"type": "string"},
                "files": {"type": "object", "additionalProperties": {"type": "string"}},
            },
            "required": ["plugin_id", "rev", "files"],
            "additionalProperties": False,
        },
    },
)

registry.register(
    name="plugin_test_stage",
    toolset="creator",
    handler=plugin_test_stage,
    check_fn=lambda: _manager is not None,
    schema={
        "name": "plugin_test_stage",
        "description": "Verify a staged plugin inside a throwaway resource-capped test sandbox (no network/secrets/broker).",
        "parameters": {
            "type": "object",
            "properties": {
                "plugin_id": {"type": "string"},
                "rev": {"type": "string"},
            },
            "required": ["plugin_id", "rev"],
            "additionalProperties": False,
        },
    },
)

registry.register(
    name="plugin_submit_for_approval",
    toolset="creator",
    handler=plugin_submit_for_approval,
    check_fn=lambda: _manager is not None,
    schema={
        "name": "plugin_submit_for_approval",
        "description": "Submit a sandbox-verified staged plugin for Owner approval (or zero-privilege auto-promotion if Owner authorized).",
        "parameters": {
            "type": "object",
            "properties": {
                "plugin_id": {"type": "string"},
                "rev": {"type": "string"},
            },
            "required": ["plugin_id", "rev"],
            "additionalProperties": False,
        },
    },
)
