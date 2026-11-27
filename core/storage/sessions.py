"""Session and message management with strict workspace scoping, serialized turn locks, and real FTS5 search."""

from __future__ import annotations

import sqlite3
import time
import uuid
from typing import Optional

from .models import (
    MessageRecord,
    MessageRole,
    SessionMode,
    SessionRecord,
    TriggerMode,
)


def _quote_fts5_phrase(query: str) -> str:
    """Safely wrap an arbitrary plain-text query as an FTS5 quoted phrase."""
    escaped = query.replace('"', '""')
    return f'"{escaped}"'


def _require_workspace_id(workspace_id: Optional[str]) -> str:
    if not workspace_id or not isinstance(workspace_id, str):
        raise ValueError("workspace_id is required for tenant-scoped session operations")
    return workspace_id


class SessionRepository:
    """Manage sessions with workspace-scoped queries, serialized turn locks, and FTS5 search."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def _assert_active_user_can_write(self, user_id: str, workspace_id: str) -> None:
        cursor = self.conn.cursor()
        cursor.execute("SELECT role, disabled_at FROM users WHERE id = ?", (user_id,))
        user_row = cursor.fetchone()
        if user_row is None or user_row["disabled_at"] is not None:
            raise PermissionError(f"User missing or disabled: {user_id}")
        role = user_row["role"]
        if role == "owner":
            return
        if role == "viewer":
            raise PermissionError(f"Viewer {user_id} cannot write to workspace {workspace_id}")
        cursor.execute(
            "SELECT workspace_role FROM workspace_members WHERE workspace_id = ? AND user_id = ?",
            (workspace_id, user_id),
        )
        member_row = cursor.fetchone()
        if member_row is None or member_row["workspace_role"] not in ("editor", "admin"):
            raise PermissionError(f"User {user_id} lacks write permission in workspace {workspace_id}")

    def create_session(
        self,
        workspace_id: str,
        title: str,
        mode: SessionMode,
        trigger_mode: TriggerMode,
        created_by_user_id: str,
    ) -> SessionRecord:
        cursor = self.conn.cursor()
        cursor.execute("SELECT status FROM workspaces WHERE id = ?", (workspace_id,))
        ws_row = cursor.fetchone()
        if ws_row is None or ws_row["status"] != "active":
            raise PermissionError(f"Cannot create session in non-active workspace: {workspace_id}")

        self._assert_active_user_can_write(created_by_user_id, workspace_id)

        session_id = str(uuid.uuid4())
        now = time.time()
        cursor.execute(
            """
            INSERT INTO sessions (
                id, workspace_id, title, mode, trigger_mode,
                created_by_user_id, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (session_id, workspace_id, title, mode, trigger_mode, created_by_user_id, now, now),
        )
        self.conn.commit()
        return SessionRecord(
            id=session_id,
            workspace_id=workspace_id,
            title=title,
            mode=mode,
            trigger_mode=trigger_mode,
            created_by_user_id=created_by_user_id,
            created_at=now,
            updated_at=now,
        )

    def get_session(
        self,
        session_id: str,
        *,
        workspace_id: str,
    ) -> Optional[SessionRecord]:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM sessions WHERE id = ? AND workspace_id = ?",
            (session_id, ws_id),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        return SessionRecord(
            id=row["id"],
            workspace_id=row["workspace_id"],
            title=row["title"],
            mode=row["mode"],  # type: ignore
            trigger_mode=row["trigger_mode"],  # type: ignore
            created_by_user_id=row["created_by_user_id"],
            active_turn_lock_id=row["active_turn_lock_id"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def list_sessions(self, workspace_id: str) -> list[SessionRecord]:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM sessions WHERE workspace_id = ? ORDER BY created_at DESC",
            (ws_id,),
        )
        return [
            SessionRecord(
                id=row["id"],
                workspace_id=row["workspace_id"],
                title=row["title"],
                mode=row["mode"],  # type: ignore
                trigger_mode=row["trigger_mode"],  # type: ignore
                created_by_user_id=row["created_by_user_id"],
                active_turn_lock_id=row["active_turn_lock_id"],
                created_at=row["created_at"],
                updated_at=row["updated_at"],
            )
            for row in cursor.fetchall()
        ]

    def acquire_turn_lock(
        self,
        session_id: str,
        lock_id: str,
        *,
        workspace_id: str,
    ) -> bool:
        ws_id = _require_workspace_id(workspace_id)
        if not lock_id:
            raise ValueError("lock_id must be non-empty")
        cursor = self.conn.cursor()
        cursor.execute(
            """
            UPDATE sessions
            SET active_turn_lock_id = ?
            WHERE id = ? AND workspace_id = ? AND active_turn_lock_id IS NULL
              AND EXISTS (SELECT 1 FROM workspaces WHERE id = ? AND status = 'active')
            """,
            (lock_id, session_id, ws_id, ws_id),
        )
        acquired = cursor.rowcount == 1
        self.conn.commit()
        return acquired

    def release_turn_lock(
        self,
        session_id: str,
        lock_id: str,
        *,
        workspace_id: str,
    ) -> bool:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()
        cursor.execute(
            """
            UPDATE sessions
            SET active_turn_lock_id = NULL
            WHERE id = ? AND workspace_id = ? AND active_turn_lock_id = ?
            """,
            (session_id, ws_id, lock_id),
        )
        released = cursor.rowcount == 1
        self.conn.commit()
        return released

    def add_message(
        self,
        session_id: str,
        workspace_id: str,
        role: MessageRole,
        actor_user_id: Optional[str],
        content_json: str,
        content_text: str = "",
        tool_calls_json: Optional[str] = None,
        lock_id: Optional[str] = None,
    ) -> MessageRecord:
        ws_id = _require_workspace_id(workspace_id)
        message_id = str(uuid.uuid4())
        now = time.time()
        cursor = self.conn.cursor()

        try:
            cursor.execute("BEGIN IMMEDIATE")

            cursor.execute(
                "SELECT id, workspace_id, active_turn_lock_id FROM sessions WHERE id = ?",
                (session_id,),
            )
            session_row = cursor.fetchone()
            if session_row is None:
                cursor.execute("ROLLBACK")
                raise ValueError(f"Session not found: {session_id}")
            if session_row["workspace_id"] != ws_id:
                cursor.execute("ROLLBACK")
                raise PermissionError(f"Session {session_id} does not belong to workspace {ws_id}")

            cursor.execute("SELECT status FROM workspaces WHERE id = ?", (ws_id,))
            ws_row = cursor.fetchone()
            if ws_row is None or ws_row["status"] != "active":
                cursor.execute("ROLLBACK")
                raise PermissionError(f"Workspace {ws_id} is not active")

            if actor_user_id is not None:
                self._assert_active_user_can_write(actor_user_id, ws_id)

            active_lock = session_row["active_turn_lock_id"]
            if active_lock is not None:
                if lock_id != active_lock:
                    cursor.execute("ROLLBACK")
                    raise PermissionError(f"Session {session_id} is locked by another turn")
            elif lock_id is not None:
                cursor.execute("ROLLBACK")
                raise PermissionError(f"Lock {lock_id} is not held on session {session_id}")

            cursor.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq FROM messages WHERE session_id = ?",
                (session_id,),
            )
            next_seq = cursor.fetchone()["next_seq"]

            cursor.execute(
                """
                INSERT INTO messages (
                    id, session_id, workspace_id, seq, role, actor_user_id,
                    content_json, content_text, tool_calls_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message_id,
                    session_id,
                    ws_id,
                    next_seq,
                    role,
                    actor_user_id,
                    content_json,
                    content_text,
                    tool_calls_json,
                    now,
                ),
            )
            cursor.execute("COMMIT")
        except Exception:
            try:
                cursor.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

        return MessageRecord(
            id=message_id,
            session_id=session_id,
            workspace_id=ws_id,
            seq=next_seq,
            role=role,
            actor_user_id=actor_user_id,
            content_json=content_json,
            content_text=content_text,
            tool_calls_json=tool_calls_json,
            created_at=now,
        )

    def get_message(
        self,
        message_id: str,
        *,
        workspace_id: str,
    ) -> Optional[MessageRecord]:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM messages WHERE id = ? AND workspace_id = ?",
            (message_id, ws_id),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        return self._row_to_message(row)

    def list_session_messages(
        self,
        session_id: str,
        *,
        workspace_id: str,
        limit: int = 100,
        offset: int = 0,
    ) -> list[MessageRecord]:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()
        cursor.execute(
            """
            SELECT * FROM messages
            WHERE session_id = ? AND workspace_id = ?
            ORDER BY seq ASC
            LIMIT ? OFFSET ?
            """,
            (session_id, ws_id, limit, offset),
        )
        return [self._row_to_message(row) for row in cursor.fetchall()]

    def search_messages(
        self,
        workspace_id: str,
        query: str,
        session_id: Optional[str] = None,
        limit: int = 50,
    ) -> list[MessageRecord]:
        """Workspace-scoped search using real FTS5 MATCH first, with escaped-LIKE fallback for literal punctuation."""
        ws_id = _require_workspace_id(workspace_id)
        if not query:
            return []
        cursor = self.conn.cursor()
        fts_phrase = _quote_fts5_phrase(query)

        # Primary path: real FTS5 index query (table name `messages_fts MATCH ?`)
        try:
            if session_id:
                cursor.execute(
                    """
                    SELECT m.* FROM messages_fts
                    INNER JOIN messages m ON m.rowid = messages_fts.rowid
                    WHERE messages_fts MATCH ? AND m.workspace_id = ? AND m.session_id = ?
                    ORDER BY m.created_at DESC
                    LIMIT ?
                    """,
                    (fts_phrase, ws_id, session_id, limit),
                )
            else:
                cursor.execute(
                    """
                    SELECT m.* FROM messages_fts
                    INNER JOIN messages m ON m.rowid = messages_fts.rowid
                    WHERE messages_fts MATCH ? AND m.workspace_id = ?
                    ORDER BY m.created_at DESC
                    LIMIT ?
                    """,
                    (fts_phrase, ws_id, limit),
                )
            rows = cursor.fetchall()
            if rows:
                return [self._row_to_message(row) for row in rows]
        except sqlite3.OperationalError:
            pass

        # Fallback only for literal substring / punctuation queries (e.g. "50%_discount")
        escaped_like = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_term = f"%{escaped_like}%"
        if session_id:
            cursor.execute(
                """
                SELECT m.* FROM messages m
                WHERE m.workspace_id = ? AND m.session_id = ? AND m.content_text LIKE ? ESCAPE '\\'
                ORDER BY m.created_at DESC
                LIMIT ?
                """,
                (ws_id, session_id, like_term, limit),
            )
        else:
            cursor.execute(
                """
                SELECT m.* FROM messages m
                WHERE m.workspace_id = ? AND m.content_text LIKE ? ESCAPE '\\'
                ORDER BY m.created_at DESC
                LIMIT ?
                """,
                (ws_id, like_term, limit),
            )
        return [self._row_to_message(row) for row in cursor.fetchall()]

    @staticmethod
    def _row_to_message(row: sqlite3.Row) -> MessageRecord:
        return MessageRecord(
            id=row["id"],
            session_id=row["session_id"],
            workspace_id=row["workspace_id"],
            seq=row["seq"],
            role=row["role"],  # type: ignore
            actor_user_id=row["actor_user_id"],
            content_json=row["content_json"],
            content_text=row["content_text"],
            tool_calls_json=row["tool_calls_json"],
            created_at=row["created_at"],
        )
