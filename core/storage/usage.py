"""Usage metering and budget tracking with strict workspace & owner scoping."""

from __future__ import annotations

import sqlite3
import time
import uuid
from typing import Optional

from .models import UsageEntry


def _require_workspace_id(workspace_id: Optional[str]) -> str:
    if not workspace_id or not isinstance(workspace_id, str):
        raise ValueError("workspace_id is required for tenant-scoped usage queries")
    return workspace_id


class UsageRepository:
    """Manage usage ledger and budget tracking."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def record_usage(
        self,
        workspace_id: str,
        provider_id: str,
        model: str,
        wire_style: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
        reasoning_tokens: int = 0,
        estimated_cost_usd: float = 0.0,
        session_id: Optional[str] = None,
        actor_user_id: Optional[str] = None,
        task: str = "main",
    ) -> UsageEntry:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()

        cursor.execute("SELECT status FROM workspaces WHERE id = ?", (ws_id,))
        ws_row = cursor.fetchone()
        if ws_row is None or ws_row["status"] != "active":
            raise PermissionError(f"Cannot record usage on non-active workspace: {ws_id}")

        if session_id is not None:
            cursor.execute("SELECT workspace_id FROM sessions WHERE id = ?", (session_id,))
            s_row = cursor.fetchone()
            if s_row is None or s_row["workspace_id"] != ws_id:
                raise PermissionError(f"Session {session_id} does not belong to workspace {ws_id}")

        if actor_user_id is not None:
            cursor.execute("SELECT disabled_at FROM users WHERE id = ?", (actor_user_id,))
            u_row = cursor.fetchone()
            if u_row is None or u_row["disabled_at"] is not None:
                raise PermissionError(f"Actor user missing or disabled: {actor_user_id}")

        entry_id = str(uuid.uuid4())
        now = time.time()
        cursor.execute(
            """
            INSERT INTO usage_ledger (
                id, session_id, workspace_id, actor_user_id, provider_id,
                model, wire_style, task, input_tokens, output_tokens,
                cache_read_tokens, cache_write_tokens, reasoning_tokens,
                estimated_cost_usd, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                session_id,
                ws_id,
                actor_user_id,
                provider_id,
                model,
                wire_style,
                task,
                input_tokens,
                output_tokens,
                cache_read_tokens,
                cache_write_tokens,
                reasoning_tokens,
                estimated_cost_usd,
                now,
            ),
        )
        self.conn.commit()
        return UsageEntry(
            id=entry_id,
            session_id=session_id,
            workspace_id=ws_id,
            actor_user_id=actor_user_id,
            provider_id=provider_id,
            model=model,
            wire_style=wire_style,
            task=task,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_read_tokens=cache_read_tokens,
            cache_write_tokens=cache_write_tokens,
            reasoning_tokens=reasoning_tokens,
            estimated_cost_usd=estimated_cost_usd,
            created_at=now,
        )

    def get_total_tokens_by_user(self, user_id: str) -> int:
        cursor = self.conn.cursor()
        cursor.execute(
            """
            SELECT COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total
            FROM usage_ledger
            WHERE actor_user_id = ?
            """,
            (user_id,),
        )
        row = cursor.fetchone()
        return row["total"] if row else 0

    def get_total_cost_by_user(self, user_id: str) -> float:
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT COALESCE(SUM(estimated_cost_usd), 0.0) AS total FROM usage_ledger WHERE actor_user_id = ?",
            (user_id,),
        )
        row = cursor.fetchone()
        return row["total"] if row else 0.0

    def get_total_tokens_by_workspace(self, workspace_id: str) -> int:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()
        cursor.execute(
            """
            SELECT COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total
            FROM usage_ledger
            WHERE workspace_id = ?
            """,
            (ws_id,),
        )
        row = cursor.fetchone()
        return row["total"] if row else 0

    def get_total_cost_by_workspace(self, workspace_id: str) -> float:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT COALESCE(SUM(estimated_cost_usd), 0.0) AS total FROM usage_ledger WHERE workspace_id = ?",
            (ws_id,),
        )
        row = cursor.fetchone()
        return row["total"] if row else 0.0

    def get_session_usage(
        self,
        session_id: str,
        workspace_id: str,
    ) -> dict[str, int | float]:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()
        cursor.execute(
            """
            SELECT
                COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total_tokens,
                COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost
            FROM usage_ledger
            WHERE session_id = ? AND workspace_id = ?
            """,
            (session_id, ws_id),
        )
        row = cursor.fetchone()
        return {
            "total_tokens": row["total_tokens"] if row else 0,
            "total_cost_usd": row["total_cost"] if row else 0.0,
        }

    def get_model_usage(
        self,
        model: str,
        workspace_id: str,
    ) -> dict[str, int | float]:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()
        cursor.execute(
            """
            SELECT
                COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total_tokens,
                COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost
            FROM usage_ledger
            WHERE model = ? AND workspace_id = ?
            """,
            (model, ws_id),
        )
        row = cursor.fetchone()
        return {
            "total_tokens": row["total_tokens"] if row else 0,
            "total_cost_usd": row["total_cost"] if row else 0.0,
        }

    def get_global_model_usage(
        self,
        model: str,
        *,
        actor_user_id: str,
    ) -> dict[str, int | float]:
        """Global cross-workspace aggregate strictly reserved for active owners."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT role, disabled_at FROM users WHERE id = ?", (actor_user_id,))
        u_row = cursor.fetchone()
        if u_row is None or u_row["disabled_at"] is not None or u_row["role"] != "owner":
            raise PermissionError("Global usage aggregates require an active owner")
        cursor.execute(
            """
            SELECT
                COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total_tokens,
                COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost
            FROM usage_ledger
            WHERE model = ?
            """,
            (model,),
        )
        row = cursor.fetchone()
        return {
            "total_tokens": row["total_tokens"] if row else 0,
            "total_cost_usd": row["total_cost"] if row else 0.0,
        }

    def get_usage_summary_by_user(self, user_id: str) -> dict[str, int | float]:
        return {
            "total_tokens": self.get_total_tokens_by_user(user_id),
            "total_cost_usd": self.get_total_cost_by_user(user_id),
        }

    def get_usage_summary_by_workspace(self, workspace_id: str) -> dict[str, int | float]:
        return {
            "total_tokens": self.get_total_tokens_by_workspace(workspace_id),
            "total_cost_usd": self.get_total_cost_by_workspace(workspace_id),
        }

    def check_budget(
        self,
        user_id: str,
        token_budget: Optional[int] = None,
        usd_budget: Optional[float] = None,
    ) -> dict[str, bool]:
        total_tokens = self.get_total_tokens_by_user(user_id)
        total_cost = self.get_total_cost_by_user(user_id)
        return {
            "tokens_exceeded": token_budget is not None and total_tokens > token_budget,
            "cost_exceeded": usd_budget is not None and total_cost > usd_budget,
        }
