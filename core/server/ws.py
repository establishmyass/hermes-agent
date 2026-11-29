"""One-use 30s WebSocket tickets and multi-human team-room hub."""

from __future__ import annotations

import asyncio
import json
import re
import threading
import uuid
from dataclasses import dataclass, field
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field

from core.llm.types import NormalizedRequest
from core.storage.models import MessageRecord, SessionRecord, UserRecord
from core.storage.workspaces import authorize_workspace_action

from .auth import assert_workspace_permission, get_state, require_user
from .config import normalize_origin

_MAX_WS_FRAME_BYTES = 256 * 1024
_MENTION_RE = re.compile(r"(?:^|\s)@agent\b", re.IGNORECASE)


def _serialize_message(msg: MessageRecord) -> dict[str, Any]:
    try:
        content = json.loads(msg.content_json)
    except json.JSONDecodeError:
        content = {"text": msg.content_text}
    tool_calls = None
    if msg.tool_calls_json:
        try:
            tool_calls = json.loads(msg.tool_calls_json)
        except json.JSONDecodeError:
            tool_calls = None
    return {
        "id": msg.id,
        "session_id": msg.session_id,
        "workspace_id": msg.workspace_id,
        "seq": msg.seq,
        "role": msg.role,
        "actor_user_id": msg.actor_user_id,
        "content": content,
        "content_text": msg.content_text,
        "tool_calls": tool_calls,
        "created_at": msg.created_at,
    }


@dataclass(eq=False)
class _Connection:
    websocket: WebSocket
    user_id: str
    username: str
    display_name: str
    role: str
    workspace_id: str
    session_id: str


class RoomHub:
    """Tracks live WebSocket connections per (workspace_id, session_id) for presence and streaming."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._rooms: dict[tuple[str, str], set[_Connection]] = {}
        self._interrupts: dict[str, threading.Event] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def _register(self, conn: _Connection) -> list[dict[str, str]]:
        key = (conn.workspace_id, conn.session_id)
        with self._lock:
            self._rooms.setdefault(key, set()).add(conn)
            return self._presence_locked(key)

    def _unregister(self, conn: _Connection) -> list[dict[str, str]]:
        key = (conn.workspace_id, conn.session_id)
        with self._lock:
            peers = self._rooms.get(key)
            if peers is not None:
                peers.discard(conn)
                if not peers:
                    self._rooms.pop(key, None)
                    return []
                return self._presence_locked(key)
            return []

    def _presence_locked(self, key: tuple[str, str]) -> list[dict[str, str]]:
        seen: dict[str, dict[str, str]] = {}
        for c in self._rooms.get(key, ()):
            seen[c.user_id] = {
                "user_id": c.user_id,
                "username": c.username,
                "display_name": c.display_name,
                "role": c.role,
            }
        return sorted(seen.values(), key=lambda x: x["username"])

    async def broadcast(self, workspace_id: str, session_id: str, payload: dict[str, Any]) -> None:
        key = (workspace_id, session_id)
        with self._lock:
            targets = list(self._rooms.get(key, ()))
        dead: list[_Connection] = []
        for conn in targets:
            try:
                await conn.websocket.send_json(payload)
            except Exception:
                dead.append(conn)
        for conn in dead:
            self._unregister(conn)

    async def broadcast_workspace(self, workspace_id: str, payload: dict[str, Any]) -> None:
        with self._lock:
            targets = [c for (ws_id, _), conns in self._rooms.items() if ws_id == workspace_id for c in conns]
        for conn in targets:
            try:
                await conn.websocket.send_json(payload)
            except Exception:
                self._unregister(conn)

    def request_interrupt(self, session_id: str) -> None:
        with self._lock:
            ev = self._interrupts.get(session_id)
            if ev is not None:
                ev.set()

    def disconnect_workspace_sync(self, workspace_id: str) -> None:
        """Workspace wipe cleanup hook: close every live WS bound to the wiped workspace."""
        with self._lock:
            conns = [c for (ws_id, _), group in list(self._rooms.items()) if ws_id == workspace_id for c in group]
            for key in [k for k in self._rooms if k[0] == workspace_id]:
                self._rooms.pop(key, None)
            loop = self._loop
        if not conns or loop is None or loop.is_closed():
            return
        for conn in conns:
            try:
                asyncio.run_coroutine_threadsafe(conn.websocket.close(code=4000), loop)
            except Exception:
                pass


router = APIRouter(tags=["websocket"])


class WSTicketRequest(BaseModel):
    workspace_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)


@router.post("/api/ws/ticket")
def create_ws_ticket(
    body: WSTicketRequest,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, body.workspace_id, "read_session")
    with state.db_lock:
        session = state.sessions.get_session(
            body.session_id,
            workspace_id=body.workspace_id,
            actor_user_id=user.id,
        )
    if session is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    ticket, expires_at = state.auth_service.mint_ws_ticket(
        user_id=user.id,
        workspace_id=body.workspace_id,
        session_id=body.session_id,
    )
    return {
        "ticket": ticket,
        "expires_at": expires_at,
        "ttl_sec": state.config.ws_ticket_ttl_sec,
    }


def _default_agent_turn(
    state,
    *,
    workspace_id: str,
    session_id: str,
    history: list[MessageRecord],
    interrupt: threading.Event,
) -> tuple[str, dict[str, Any]]:
    """Run a turn via FailoverRouter if a model group is configured, else return an informative notice."""
    with state.db_lock:
        ws = state.workspaces.get_workspace(workspace_id, trusted_system=True)
    group_id = ws.default_model_group if ws else "main"
    try:
        state.llm_store.get_group(group_id)
    except KeyError:
        return (
            "No LLM provider failover group is configured for this workspace yet. "
            "Open Providers to add an endpoint and assign the 'main' group.",
            {"provider_id": "none", "model": "unconfigured", "wire_style": "none"},
        )

    messages: list[dict[str, Any]] = []
    for item in history[-40:]:
        role = item.role if item.role in ("user", "assistant", "system") else "user"
        messages.append({"role": role, "content": item.content_text})

    chunks: list[str] = []
    final_resp = None
    for event in state.llm_router.stream(group_id, NormalizedRequest(messages=messages)):
        if interrupt.is_set():
            break
        if event.type == "text" and event.text:
            chunks.append(event.text)
        elif event.type == "done" and event.response is not None:
            final_resp = event.response
    text = (final_resp.content if final_resp and final_resp.content else "".join(chunks)) or ""
    usage_meta: dict[str, Any] = {
        "provider_id": group_id,
        "model": final_resp.model if final_resp else "unknown",
        "wire_style": "four_wire",
    }
    if final_resp and final_resp.usage:
        usage_meta.update(
            input_tokens=final_resp.usage.input_tokens,
            output_tokens=final_resp.usage.output_tokens,
            cache_read_tokens=final_resp.usage.cached_tokens,
            cache_write_tokens=final_resp.usage.cache_write_tokens,
            reasoning_tokens=final_resp.usage.reasoning_tokens,
        )
    return text, usage_meta


async def _handle_message_send(
    websocket: WebSocket,
    state,
    hub: RoomHub,
    conn: _Connection,
    payload: dict[str, Any],
) -> None:
    text = str(payload.get("content") or "").strip()
    if not text:
        await websocket.send_json({"type": "error", "code": 400, "error": "Empty message"})
        return
    if len(text.encode("utf-8")) > 64 * 1024:
        await websocket.send_json({"type": "error", "code": 413, "error": "Message too large"})
        return

    with state.db_lock:
        if not authorize_workspace_action(state.conn, conn.user_id, conn.workspace_id, "write_message"):
            await websocket.send_json({"type": "error", "code": 403, "error": "Forbidden"})
            return
        session: SessionRecord | None = state.sessions.get_session(
            conn.session_id,
            workspace_id=conn.workspace_id,
            actor_user_id=conn.user_id,
        )
        if session is None:
            await websocket.send_json({"type": "error", "code": 404, "error": "Session not found"})
            return

    should_trigger_agent = session.trigger_mode == "always" or bool(_MENTION_RE.search(text))
    lock_id = uuid.uuid4().hex if should_trigger_agent else None

    if lock_id is not None:
        with state.db_lock:
            acquired = state.sessions.acquire_turn_lock(
                conn.session_id,
                lock_id,
                workspace_id=conn.workspace_id,
                actor_user_id=conn.user_id,
            )
        if not acquired:
            await websocket.send_json({"type": "error", "code": 409, "error": "Turn already in progress"})
            return

    interrupt = threading.Event()
    if lock_id is not None:
        with hub._lock:
            hub._interrupts[conn.session_id] = interrupt

    try:
        with state.db_lock:
            user_msg = state.sessions.add_message(
                session_id=conn.session_id,
                workspace_id=conn.workspace_id,
                role="user",
                actor_user_id=conn.user_id,
                content_json=json.dumps({"text": text}),
                content_text=text,
                lock_id=lock_id,
            )
        await hub.broadcast(
            conn.workspace_id,
            conn.session_id,
            {"type": "message.committed", "message": _serialize_message(user_msg)},
        )

        if not should_trigger_agent:
            return

        with state.db_lock:
            history = state.sessions.list_session_messages(
                conn.session_id,
                workspace_id=conn.workspace_id,
                limit=100,
                trusted_system=True,
            )

        if state.agent_runner is not None:
            reply_text, usage_meta = await asyncio.to_thread(
                state.agent_runner,
                state,
                workspace_id=conn.workspace_id,
                session_id=conn.session_id,
                user_id=conn.user_id,
                history=history,
                interrupt=interrupt,
            )
        else:
            reply_text, usage_meta = await asyncio.to_thread(
                _default_agent_turn,
                state,
                workspace_id=conn.workspace_id,
                session_id=conn.session_id,
                history=history,
                interrupt=interrupt,
            )

        if reply_text:
            await hub.broadcast(
                conn.workspace_id,
                conn.session_id,
                {"type": "turn.delta", "session_id": conn.session_id, "delta": reply_text},
            )

        with state.db_lock:
            assistant_msg = state.sessions.add_message(
                session_id=conn.session_id,
                workspace_id=conn.workspace_id,
                role="assistant",
                actor_user_id=None,
                content_json=json.dumps({"text": reply_text}),
                content_text=reply_text,
                lock_id=lock_id,
                trusted_system=True,
            )
            if usage_meta and usage_meta.get("provider_id") not in (None, "none"):
                state.usage.record_usage(
                    workspace_id=conn.workspace_id,
                    provider_id=str(usage_meta.get("provider_id", "main")),
                    model=str(usage_meta.get("model", "unknown")),
                    wire_style=str(usage_meta.get("wire_style", "four_wire")),
                    input_tokens=int(usage_meta.get("input_tokens", 0)),
                    output_tokens=int(usage_meta.get("output_tokens", 0)),
                    cache_read_tokens=int(usage_meta.get("cache_read_tokens", 0)),
                    cache_write_tokens=int(usage_meta.get("cache_write_tokens", 0)),
                    reasoning_tokens=int(usage_meta.get("reasoning_tokens", 0)),
                    estimated_cost_usd=float(usage_meta.get("estimated_cost_usd", 0.0)),
                    session_id=conn.session_id,
                    actor_user_id=conn.user_id,
                )
        await hub.broadcast(
            conn.workspace_id,
            conn.session_id,
            {"type": "message.committed", "message": _serialize_message(assistant_msg)},
        )
    except PermissionError:
        await websocket.send_json({"type": "error", "code": 403, "error": "Forbidden"})
    except Exception:
        await websocket.send_json({"type": "error", "code": 500, "error": "Turn execution failed"})
    finally:
        if lock_id is not None:
            with hub._lock:
                hub._interrupts.pop(conn.session_id, None)
            with state.db_lock:
                try:
                    state.sessions.release_turn_lock(
                        conn.session_id,
                        lock_id,
                        workspace_id=conn.workspace_id,
                        actor_user_id=conn.user_id,
                    )
                except Exception:
                    pass


@router.websocket("/api/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    state = websocket.app.state.server
    hub: RoomHub = state.ws_hub
    hub._loop = asyncio.get_running_loop()

    # 1. Strict Origin check on WS upgrade BEFORE accepting
    origin = websocket.headers.get("origin")
    if origin is None:
        await websocket.close(code=4403)
        return
    try:
        normalized_origin = normalize_origin(origin)
    except ValueError:
        await websocket.close(code=4403)
        return
    if normalized_origin not in state.config.allowed_origins:
        await websocket.close(code=4403)
        return

    # 2. Consume single-use <= 30s ticket atomically BEFORE accepting
    ticket = websocket.query_params.get("ticket")
    entry = state.auth_service.consume_ws_ticket(ticket)
    if entry is None:
        await websocket.close(code=4401)
        return

    # 3. DB-authoritative re-check of active user + workspace access + session existence
    with state.db_lock:
        user = state.users.get_user(entry.user_id)
        allowed = (
            user is not None
            and user.disabled_at is None
            and authorize_workspace_action(state.conn, user.id, entry.workspace_id, "read_session")
        )
        session = (
            state.sessions.get_session(entry.session_id, workspace_id=entry.workspace_id, actor_user_id=user.id)
            if allowed and user is not None
            else None
        )
    if not allowed or user is None or session is None:
        await websocket.close(code=4403)
        return

    await websocket.accept()
    conn = _Connection(
        websocket=websocket,
        user_id=user.id,
        username=user.username,
        display_name=user.display_name,
        role=user.role,
        workspace_id=entry.workspace_id,
        session_id=entry.session_id,
    )
    presence = hub._register(conn)
    await hub.broadcast(
        conn.workspace_id,
        conn.session_id,
        {"type": "presence.update", "session_id": conn.session_id, "members": presence},
    )

    try:
        while True:
            raw = await websocket.receive_text()
            if len(raw.encode("utf-8")) > _MAX_WS_FRAME_BYTES:
                await websocket.send_json({"type": "error", "code": 413, "error": "Frame too large"})
                continue
            try:
                frame = json.loads(raw)
            except json.JSONDecodeError:
                await websocket.send_json({"type": "error", "code": 400, "error": "Invalid JSON"})
                continue
            if not isinstance(frame, dict):
                await websocket.send_json({"type": "error", "code": 400, "error": "Expected JSON object"})
                continue

            event_type = frame.get("type")
            if event_type == "presence.ping":
                await websocket.send_json({"type": "presence.pong"})
            elif event_type == "room.typing":
                await hub.broadcast(
                    conn.workspace_id,
                    conn.session_id,
                    {
                        "type": "room.typing",
                        "session_id": conn.session_id,
                        "user_id": conn.user_id,
                        "display_name": conn.display_name,
                        "typing": bool(frame.get("typing", True)),
                    },
                )
            elif event_type == "turn.interrupt":
                with state.db_lock:
                    can_write = authorize_workspace_action(
                        state.conn, conn.user_id, conn.workspace_id, "write_message"
                    )
                if not can_write:
                    await websocket.send_json({"type": "error", "code": 403, "error": "Forbidden"})
                else:
                    hub.request_interrupt(conn.session_id)
            elif event_type == "message.send":
                await _handle_message_send(websocket, state, hub, conn, frame)
            else:
                await websocket.send_json({"type": "error", "code": 400, "error": "Unknown event type"})
    except WebSocketDisconnect:
        pass
    finally:
        remaining = hub._unregister(conn)
        if remaining:
            await hub.broadcast(
                conn.workspace_id,
                conn.session_id,
                {"type": "presence.update", "session_id": conn.session_id, "members": remaining},
            )
