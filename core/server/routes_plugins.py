"""Owner-gated plugin management, Creator Mode staging review, and scoped plugin UI RPC routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from core.storage.models import UserRecord

from .auth import get_state, require_owner, require_user

router = APIRouter(prefix="/api/plugins", tags=["plugins"])

_BLOCKED_RPC_PREFIXES = ("auth.", "approval.", "broker.", "vps.tier2", "admin.", "system.")


class PluginStageReviewBody(BaseModel):
    rev: str = Field(min_length=1, max_length=64)
    owner_granted_tier1: bool = False


class PluginRPCBody(BaseModel):
    action: str = Field(min_length=1, max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)


@router.get("")
def list_plugins(request: Request, user: UserRecord = Depends(require_user)) -> dict[str, Any]:
    state = get_state(request)
    kernel = state.plugin_kernel
    plugins: list[dict[str, Any]] = []
    for plugin_id, manifest in sorted(kernel._manifests.items()):
        perms = manifest.permissions
        plugins.append({
            "id": plugin_id,
            "name": manifest.name,
            "version": manifest.version,
            "tier": manifest.tier,
            "permissions": {
                "secrets": list(perms.secrets),
                "network_egress": list(perms.network_egress),
                "workspace_fs": perms.workspace_fs,
                "external_control": perms.external_control,
                "ui_widget": perms.ui_widget,
                "routes": list(perms.routes),
            },
            "ui_slots": [
                {"slot_id": s.slot_id, "mode": s.mode, "config": s.config}
                for owner_pid, s in kernel._ui_slots.values()
                if owner_pid == plugin_id
            ],
        })
    return {"plugins": plugins}


@router.get("/staging")
def list_staging(request: Request, owner: UserRecord = Depends(require_owner)) -> dict[str, Any]:
    state = get_state(request)
    return {"staged": state.creator.list_staged()}


@router.post("/staging/{plugin_id}/approve")
def approve_staged_plugin(
    plugin_id: str,
    body: PluginStageReviewBody,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        rec = state.creator.approve_stage(
            plugin_id,
            body.rev,
            actor_role=owner.role,
            owner_granted_tier1=body.owner_granted_tier1,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    with state.db_lock:
        state.audit.log_event(
            category="plugin",
            action="approve_stage",
            decision="allow",
            actor_user_id=owner.id,
            target=f"{plugin_id}@{body.rev}",
        )
    return {"staged": rec.to_dict()}


@router.post("/staging/{plugin_id}/reject")
def reject_staged_plugin(
    plugin_id: str,
    body: PluginStageReviewBody,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        rec = state.creator.reject_stage(plugin_id, body.rev, actor_role=owner.role)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    with state.db_lock:
        state.audit.log_event(
            category="plugin",
            action="reject_stage",
            decision="deny",
            actor_user_id=owner.id,
            target=f"{plugin_id}@{body.rev}",
        )
    return {"staged": rec.to_dict()}


@router.post("/{plugin_id}/remove")
def remove_plugin(
    plugin_id: str,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    if plugin_id not in state.plugin_kernel._scopes:
        raise HTTPException(status_code=404, detail="Plugin not mounted")
    if plugin_id in state.plugin_loader._hosts:
        state.plugin_loader.unmount(plugin_id)
    else:
        state.plugin_kernel.unmount(plugin_id)
    with state.db_lock:
        state.audit.log_event(
            category="plugin",
            action="remove",
            decision="allow",
            actor_user_id=owner.id,
            target=plugin_id,
        )
    return {"removed": True, "plugin_id": plugin_id}


@router.post("/{plugin_id}/rpc")
def invoke_plugin_rpc(
    plugin_id: str,
    body: PluginRPCBody,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    """Narrow permission-checked RPC bridge endpoint for declarative / sandboxed iframe widgets."""
    state = get_state(request)
    if user.role == "viewer":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Viewer role cannot invoke plugin actions")
    action = body.action.strip()
    if any(action.lower().startswith(prefix) for prefix in _BLOCKED_RPC_PREFIXES):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Reserved RPC namespace blocked")
    scope = state.plugin_kernel._scopes.get(plugin_id)
    if scope is None:
        raise HTTPException(status_code=404, detail="Plugin not mounted")
    tool = state.plugin_kernel.get_tool(action)
    if tool is None or state.plugin_kernel.get_tool_owner(action) != plugin_id:
        raise HTTPException(status_code=403, detail="Action not declared by this plugin")
    try:
        output = tool.handler(body.params)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except Exception:
        raise HTTPException(status_code=500, detail="Plugin RPC execution failed") from None
    return {"ok": True, "result": output}
