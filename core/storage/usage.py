"""Usage metering and budget tracking.

Tracks per-call token usage, estimated costs, and aggregated budget checks.
"""

from __future__ import annotations

import sqlite3
import time
import uuid
from typing import Optional

from .models import UsageEntry


class UsageRepository:
    """Manage usage ledger and budget tracking."""

    def __init__(self, conn: sqlite3.Connection):
        """
        Initialize usage repository.

        Args:
            conn: sqlite3 connection with foreign keys enabled.
        """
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
        """
        Record a usage entry in the ledger.

        Args:
            workspace_id: Workspace ID.
            provider_id: Provider ID (e.g., 'anthropic', 'openai').
            model: Model name.
            wire_style: Wire style (e.g., 'messages', 'raw').
            input_tokens: Input tokens used.
            output_tokens: Output tokens used.
            cache_read_tokens: Cache read tokens.
            cache_write_tokens: Cache write tokens.
            reasoning_tokens: Reasoning tokens.
            estimated_cost_usd: Estimated USD cost.
            session_id: Optional session ID.
            actor_user_id: Optional actor user ID.
            task: Task identifier.

        Returns:
            Created UsageEntry.
        """
        entry_id = str(uuid.uuid4())
        now = time.time()

        cursor = self.conn.cursor()
        cursor.execute("""
        INSERT INTO usage_ledger (
            id, session_id, workspace_id, actor_user_id, provider_id,
            model, wire_style, task, input_tokens, output_tokens,
            cache_read_tokens, cache_write_tokens, reasoning_tokens,
            estimated_cost_usd, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            entry_id,
            session_id,
            workspace_id,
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
        ))
        self.conn.commit()

        return UsageEntry(
            id=entry_id,
            session_id=session_id,
            workspace_id=workspace_id,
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
        """
        Get total tokens used by a user across all sessions.

        Args:
            user_id: User ID.

        Returns:
            Total tokens (input + output + reasoning).
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) as total
        FROM usage_ledger
        WHERE actor_user_id = ?
        """, (user_id,))
        row = cursor.fetchone()
        return row["total"] if row else 0

    def get_total_cost_by_user(self, user_id: str) -> float:
        """
        Get total estimated USD cost for a user.

        Args:
            user_id: User ID.

        Returns:
            Total estimated USD cost.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT COALESCE(SUM(estimated_cost_usd), 0.0) as total
        FROM usage_ledger
        WHERE actor_user_id = ?
        """, (user_id,))
        row = cursor.fetchone()
        return row["total"] if row else 0.0

    def get_total_tokens_by_workspace(self, workspace_id: str) -> int:
        """
        Get total tokens used in a workspace.

        Args:
            workspace_id: Workspace ID.

        Returns:
            Total tokens.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) as total
        FROM usage_ledger
        WHERE workspace_id = ?
        """, (workspace_id,))
        row = cursor.fetchone()
        return row["total"] if row else 0

    def get_total_cost_by_workspace(self, workspace_id: str) -> float:
        """
        Get total estimated USD cost for a workspace.

        Args:
            workspace_id: Workspace ID.

        Returns:
            Total estimated USD cost.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT COALESCE(SUM(estimated_cost_usd), 0.0) as total
        FROM usage_ledger
        WHERE workspace_id = ?
        """, (workspace_id,))
        row = cursor.fetchone()
        return row["total"] if row else 0.0

    def get_session_usage(
        self,
        session_id: str,
        workspace_id: Optional[str] = None,
    ) -> dict[str, int | float]:
        """
        Get usage for a session with optional workspace scoping.

        Args:
            session_id: Session ID.
            workspace_id: Optional workspace ID for strict scoping.

        Returns:
            Dictionary with tokens and cost totals.
        """
        cursor = self.conn.cursor()

        if workspace_id is not None:
            cursor.execute("""
            SELECT
                COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) as total_tokens,
                COALESCE(SUM(estimated_cost_usd), 0.0) as total_cost
            FROM usage_ledger
            WHERE session_id = ? AND workspace_id = ?
            """, (session_id, workspace_id))
        else:
            cursor.execute("""
            SELECT
                COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) as total_tokens,
                COALESCE(SUM(estimated_cost_usd), 0.0) as total_cost
            FROM usage_ledger
            WHERE session_id = ?
            """, (session_id,))

        row = cursor.fetchone()
        return {
            "total_tokens": row["total_tokens"] if row else 0,
            "total_cost_usd": row["total_cost"] if row else 0.0,
        }

    def get_model_usage(
        self,
        model: str,
        workspace_id: Optional[str] = None,
    ) -> dict[str, int | float]:
        """
        Get usage for a model with optional workspace scoping.

        Args:
            model: Model name.
            workspace_id: Optional workspace ID for strict scoping.

        Returns:
            Dictionary with tokens and cost totals.
        """
        cursor = self.conn.cursor()

        if workspace_id is not None:
            cursor.execute("""
            SELECT
                COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) as total_tokens,
                COALESCE(SUM(estimated_cost_usd), 0.0) as total_cost
            FROM usage_ledger
            WHERE model = ? AND workspace_id = ?
            """, (model, workspace_id))
        else:
            cursor.execute("""
            SELECT
                COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) as total_tokens,
                COALESCE(SUM(estimated_cost_usd), 0.0) as total_cost
            FROM usage_ledger
            WHERE model = ?
            """, (model,))

        row = cursor.fetchone()
        return {
            "total_tokens": row["total_tokens"] if row else 0,
            "total_cost_usd": row["total_cost"] if row else 0.0,
        }

    def get_total_tokens_by_session(self, session_id: str) -> int:
        """
        Get total tokens used in a session.

        Args:
            session_id: Session ID.

        Returns:
            Total tokens.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) as total
        FROM usage_ledger
        WHERE session_id = ?
        """, (session_id,))
        row = cursor.fetchone()
        return row["total"] if row else 0

    def get_total_cost_by_session(self, session_id: str) -> float:
        """
        Get total estimated USD cost for a session.

        Args:
            session_id: Session ID.

        Returns:
            Total estimated USD cost.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT COALESCE(SUM(estimated_cost_usd), 0.0) as total
        FROM usage_ledger
        WHERE session_id = ?
        """, (session_id,))
        row = cursor.fetchone()
        return row["total"] if row else 0.0

    def get_total_tokens_by_model(self, model: str) -> int:
        """
        Get total tokens used for a specific model.

        Args:
            model: Model name.

        Returns:
            Total tokens.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) as total
        FROM usage_ledger
        WHERE model = ?
        """, (model,))
        row = cursor.fetchone()
        return row["total"] if row else 0

    def get_total_cost_by_model(self, model: str) -> float:
        """
        Get total estimated USD cost for a model.

        Args:
            model: Model name.

        Returns:
            Total estimated USD cost.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT COALESCE(SUM(estimated_cost_usd), 0.0) as total
        FROM usage_ledger
        WHERE model = ?
        """, (model,))
        row = cursor.fetchone()
        return row["total"] if row else 0.0

    def get_usage_summary_by_user(self, user_id: str) -> dict[str, int | float]:
        """
        Get a comprehensive usage summary for a user.

        Args:
            user_id: User ID.

        Returns:
            Dictionary with tokens and cost totals.
        """
        return {
            "total_tokens": self.get_total_tokens_by_user(user_id),
            "total_cost_usd": self.get_total_cost_by_user(user_id),
        }

    def get_usage_summary_by_workspace(self, workspace_id: str) -> dict[str, int | float]:
        """
        Get a comprehensive usage summary for a workspace.

        Args:
            workspace_id: Workspace ID.

        Returns:
            Dictionary with tokens and cost totals.
        """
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
        """
        Check if user has exceeded budget limits.

        Args:
            user_id: User ID.
            token_budget: Monthly token budget (None = no limit).
            usd_budget: Monthly USD budget (None = no limit).

        Returns:
            Dictionary with 'tokens_exceeded' and 'cost_exceeded' flags.
        """
        total_tokens = self.get_total_tokens_by_user(user_id)
        total_cost = self.get_total_cost_by_user(user_id)

        return {
            "tokens_exceeded": token_budget is not None and total_tokens > token_budget,
            "cost_exceeded": usd_budget is not None and total_cost > usd_budget,
        }
