"""Session and message management with serialized turn locks.

Handles solo and team-room sessions, serialized turn locks, and ordered message writes.
"""

from __future__ import annotations

import sqlite3
import time
import uuid
import json
from typing import Optional, Any

from .models import (
    SessionRecord,
    MessageRecord,
    SessionMode,
    TriggerMode,
    MessageRole,
)


class SessionRepository:
    """Manage sessions with serialized turn locks and message ordering."""

    def __init__(self, conn: sqlite3.Connection):
        """
        Initialize session repository.

        Args:
            conn: sqlite3 connection with foreign keys enabled.
        """
        self.conn = conn

    def create_session(
        self,
        workspace_id: str,
        title: str,
        mode: SessionMode,
        trigger_mode: TriggerMode,
        created_by_user_id: str,
    ) -> SessionRecord:
        """
        Create a new session in an active workspace.

        Rejects if workspace doesn't exist or is not active.

        Args:
            workspace_id: Workspace ID.
            title: Session title.
            mode: Session mode (solo or team_room).
            trigger_mode: Trigger mode (always or mention).
            created_by_user_id: User ID creating the session.

        Returns:
            Created SessionRecord.

        Raises:
            PermissionError: If workspace is not active.
        """
        session_id = str(uuid.uuid4())
        now = time.time()

        cursor = self.conn.cursor()

        # Verify workspace exists and is active
        cursor.execute(
            "SELECT status FROM workspaces WHERE id = ?",
            (workspace_id,),
        )
        ws_row = cursor.fetchone()

        if ws_row is None or ws_row["status"] != "active":
            raise PermissionError(f"Cannot create session in non-active workspace: {workspace_id}")

        cursor.execute("""
        INSERT INTO sessions (
            id, workspace_id, title, mode, trigger_mode,
            created_by_user_id, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            session_id,
            workspace_id,
            title,
            mode,
            trigger_mode,
            created_by_user_id,
            now,
            now,
        ))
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
        workspace_id: Optional[str] = None,
    ) -> Optional[SessionRecord]:
        """
        Retrieve a session by ID with optional workspace_id scoping.

        When workspace_id is provided, strictly filters to enforce tenant isolation.

        Args:
            session_id: Session ID.
            workspace_id: Optional workspace ID for strict scoping.

        Returns:
            SessionRecord if found and authorized, None otherwise.
        """
        cursor = self.conn.cursor()

        if workspace_id is not None:
            cursor.execute(
                "SELECT * FROM sessions WHERE id = ? AND workspace_id = ?",
                (session_id, workspace_id),
            )
        else:
            cursor.execute("SELECT * FROM sessions WHERE id = ?", (session_id,))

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
        """
        List all sessions in a workspace.

        Args:
            workspace_id: Workspace ID.

        Returns:
            List of SessionRecord objects ordered by creation time.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT * FROM sessions
        WHERE workspace_id = ?
        ORDER BY created_at DESC
        """, (workspace_id,))
        rows = cursor.fetchall()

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
            for row in rows
        ]

    def acquire_turn_lock(
        self,
        session_id: str,
        lock_id: str,
        *,
        workspace_id: Optional[str] = None,
    ) -> bool:
        """
        Acquire an exclusive turn lock for a session.

        Prevents concurrent message interleaving in team_room sessions.
        Uses atomic SQLite UPDATE to avoid races.
        Returns immediately with rowcount result (never re-reads).

        Args:
            session_id: Session ID.
            lock_id: Unique lock identifier (typically a turn UUID).
            workspace_id: Optional workspace ID for strict scoping.

        Returns:
            True if lock acquired (rowcount == 1), False otherwise.

        Raises:
            PermissionError: If workspace_id mismatch or workspace not active.
        """
        cursor = self.conn.cursor()

        # If workspace_id provided, verify session belongs to it
        if workspace_id is not None:
            cursor.execute(
                "SELECT workspace_id FROM sessions WHERE id = ?",
                (session_id,),
            )
            row = cursor.fetchone()
            if row is None or row["workspace_id"] != workspace_id:
                raise PermissionError(f"Session {session_id} not in workspace {workspace_id}")

            # Check workspace is active
            cursor.execute(
                "SELECT status FROM workspaces WHERE id = ?",
                (workspace_id,),
            )
            ws_row = cursor.fetchone()
            if ws_row is None or ws_row["status"] != "active":
                raise PermissionError(f"Workspace {workspace_id} is not active")

        # Atomic compare-and-set: set lock only if currently None
        cursor.execute("""
        UPDATE sessions
        SET active_turn_lock_id = ?
        WHERE id = ? AND active_turn_lock_id IS NULL
        """, (lock_id, session_id))

        self.conn.commit()

        # Return success directly from rowcount (never re-read to avoid races)
        return cursor.rowcount == 1

    def release_turn_lock(
        self,
        session_id: str,
        lock_id: str,
        *,
        workspace_id: Optional[str] = None,
    ) -> bool:
        """
        Release a turn lock.

        Args:
            session_id: Session ID.
            lock_id: Lock identifier to release.
            workspace_id: Optional workspace ID for strict scoping.

        Returns:
            True if lock was held and released (rowcount == 1), False otherwise.

        Raises:
            PermissionError: If workspace_id mismatch or workspace not active.
        """
        cursor = self.conn.cursor()

        # If workspace_id provided, verify session belongs to it
        if workspace_id is not None:
            cursor.execute(
                "SELECT workspace_id FROM sessions WHERE id = ?",
                (session_id,),
            )
            row = cursor.fetchone()
            if row is None or row["workspace_id"] != workspace_id:
                raise PermissionError(f"Session {session_id} not in workspace {workspace_id}")

        # Only release if lock_id matches
        cursor.execute("""
        UPDATE sessions
        SET active_turn_lock_id = NULL
        WHERE id = ? AND active_turn_lock_id = ?
        """, (session_id, lock_id))

        self.conn.commit()

        return cursor.rowcount == 1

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
        """
        Add a message to a session atomically with sequence allocation.

        Verifies session exists, belongs to workspace_id, workspace is active,
        and optionally enforces lock_id hold. All atomically in BEGIN IMMEDIATE transaction.

        Args:
            session_id: Session ID.
            workspace_id: Workspace ID (must match session).
            role: Message role (user or assistant).
            actor_user_id: User ID of actor (None for assistant).
            content_json: JSON-encoded message content.
            content_text: Plain text content for FTS5 indexing.
            tool_calls_json: JSON-encoded tool calls if any.
            lock_id: Optional lock ID; if provided, enforces session.active_turn_lock_id == lock_id.

        Returns:
            Created MessageRecord.

        Raises:
            PermissionError: If session/workspace mismatch, workspace not active, or lock not held.
            ValueError: If session not found.
        """
        message_id = str(uuid.uuid4())
        now = time.time()

        cursor = self.conn.cursor()

        try:
            # Atomic transaction: verify session, allocate seq, insert message
            cursor.execute("BEGIN IMMEDIATE")

            # Verify session exists and belongs to workspace_id
            cursor.execute(
                "SELECT id, workspace_id, active_turn_lock_id FROM sessions WHERE id = ?",
                (session_id,),
            )
            session_row = cursor.fetchone()

            if session_row is None:
                cursor.execute("ROLLBACK")
                raise ValueError(f"Session not found: {session_id}")

            if session_row["workspace_id"] != workspace_id:
                cursor.execute("ROLLBACK")
                raise PermissionError(f"Session {session_id} does not belong to workspace {workspace_id}")

            # Verify workspace is active
            cursor.execute(
                "SELECT status FROM workspaces WHERE id = ?",
                (workspace_id,),
            )
            ws_row = cursor.fetchone()

            if ws_row is None or ws_row["status"] != "active":
                cursor.execute("ROLLBACK")
                raise PermissionError(f"Workspace {workspace_id} is not active")

            # If lock_id provided, verify it's held
            if lock_id is not None:
                if session_row["active_turn_lock_id"] != lock_id:
                    cursor.execute("ROLLBACK")
                    raise PermissionError(f"Lock {lock_id} not held on session {session_id}")

            # Get next seq for this session (inside transaction)
            cursor.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 as next_seq FROM messages WHERE session_id = ?",
                (session_id,),
            )
            next_seq = cursor.fetchone()["next_seq"]

            # Insert message
            cursor.execute("""
            INSERT INTO messages (
                id, session_id, workspace_id, seq, role, actor_user_id,
                content_json, content_text, tool_calls_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                message_id,
                session_id,
                workspace_id,
                next_seq,
                role,
                actor_user_id,
                content_json,
                content_text,
                tool_calls_json,
                now,
            ))

            cursor.execute("COMMIT")

        except Exception:
            try:
                cursor.execute("ROLLBACK")
            except Exception:
                pass
            raise

        return MessageRecord(
            id=message_id,
            session_id=session_id,
            workspace_id=workspace_id,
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
        workspace_id: Optional[str] = None,
    ) -> Optional[MessageRecord]:
        """
        Retrieve a message by ID with optional workspace_id scoping.

        When workspace_id is provided, strictly filters to enforce tenant isolation.

        Args:
            message_id: Message ID.
            workspace_id: Optional workspace ID for strict scoping.

        Returns:
            MessageRecord if found and authorized, None otherwise.
        """
        cursor = self.conn.cursor()

        if workspace_id is not None:
            cursor.execute(
                "SELECT * FROM messages WHERE id = ? AND workspace_id = ?",
                (message_id, workspace_id),
            )
        else:
            cursor.execute("SELECT * FROM messages WHERE id = ?", (message_id,))

        row = cursor.fetchone()

        if row is None:
            return None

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

    def list_session_messages(
        self,
        session_id: str,
        *,
        workspace_id: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[MessageRecord]:
        """
        List messages from a session in order with optional workspace_id scoping.

        Args:
            session_id: Session ID.
            workspace_id: Optional workspace ID for strict scoping.
            limit: Maximum messages to return.
            offset: Offset for pagination.

        Returns:
            List of MessageRecord objects ordered by seq.
        """
        cursor = self.conn.cursor()

        if workspace_id is not None:
            cursor.execute("""
            SELECT * FROM messages
            WHERE session_id = ? AND workspace_id = ?
            ORDER BY seq ASC
            LIMIT ? OFFSET ?
            """, (session_id, workspace_id, limit, offset))
        else:
            cursor.execute("""
            SELECT * FROM messages
            WHERE session_id = ?
            ORDER BY seq ASC
            LIMIT ? OFFSET ?
            """, (session_id, limit, offset))

        rows = cursor.fetchall()

        return [
            MessageRecord(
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
            for row in rows
        ]

    def search_messages(
        self,
        workspace_id: str,
        query: str,
        session_id: Optional[str] = None,
        limit: int = 50,
    ) -> list[MessageRecord]:
        """
        Full-text search messages within a workspace using FTS5.

        Escapes special FTS5 characters in the query. Strictly scoped to workspace_id.

        Args:
            workspace_id: Workspace ID (required for isolation).
            query: Search query pattern (plain text, special chars escaped).
            session_id: Optional session ID to narrow search.
            limit: Maximum results.

        Returns:
            List of matching MessageRecord objects.
        """
        cursor = self.conn.cursor()

        # Escape special FTS5 characters: *, ", etc.
        # For simple LIKE fallback, escape %, _, \ with backslash
        escaped_query = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

        if session_id:
            # Try FTS5 search first
            try:
                cursor.execute("""
                SELECT m.* FROM messages m
                INNER JOIN messages_fts fts ON m.rowid = fts.rowid
                WHERE fts.workspace_id = ? AND m.session_id = ? AND fts MATCH ?
                ORDER BY m.created_at DESC
                LIMIT ?
                """, (workspace_id, session_id, query, limit))
                rows = cursor.fetchall()

                if rows:
                    return [
                        MessageRecord(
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
                        for row in rows
                    ]
            except sqlite3.OperationalError:
                pass  # FTS5 MATCH failed; fall back to LIKE

            # Fallback to LIKE search with escaping
            search_term = f"%{escaped_query}%"
            cursor.execute("""
            SELECT m.* FROM messages m
            WHERE m.workspace_id = ? AND m.session_id = ? AND m.content_text LIKE ? ESCAPE '\\'
            ORDER BY m.created_at DESC
            LIMIT ?
            """, (workspace_id, session_id, search_term, limit))
        else:
            # Try FTS5 search first (workspace-wide)
            try:
                cursor.execute("""
                SELECT m.* FROM messages m
                INNER JOIN messages_fts fts ON m.rowid = fts.rowid
                WHERE fts.workspace_id = ? AND fts MATCH ?
                ORDER BY m.created_at DESC
                LIMIT ?
                """, (workspace_id, query, limit))
                rows = cursor.fetchall()

                if rows:
                    return [
                        MessageRecord(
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
                        for row in rows
                    ]
            except sqlite3.OperationalError:
                pass  # FTS5 MATCH failed; fall back to LIKE

            # Fallback to LIKE search with escaping
            search_term = f"%{escaped_query}%"
            cursor.execute("""
            SELECT m.* FROM messages m
            WHERE m.workspace_id = ? AND m.content_text LIKE ? ESCAPE '\\'
            ORDER BY m.created_at DESC
            LIMIT ?
            """, (workspace_id, search_term, limit))

        rows = cursor.fetchall()

        return [
            MessageRecord(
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
            for row in rows
        ]
