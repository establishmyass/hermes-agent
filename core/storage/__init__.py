"""Multi-user RBAC workspace storage layer.

A clean, single-database SQLite WAL storage implementation supporting:
- Users & roles (owner/member/viewer)
- Isolated Project/Engagement Workspaces
- Serialized multi-user chat sessions with turn locks
- Per-user/workspace usage & cost ledgers
- Audit logs (append-only)
- Workspace export (.tar.gz) and atomic secure wipe
"""

from __future__ import annotations

from .models import (
    Role,
    WorkspaceKind,
    WorkspaceRole,
    SessionMode,
    TriggerMode,
    MessageRole,
    AuditDecision,
    UserRecord,
    WorkspaceRecord,
    WorkspaceMemberRecord,
    SessionRecord,
    MessageRecord,
    WorkspaceMemoryEntry,
    UsageEntry,
    AuditEventRecord,
)
from .schema import (
    setup_connection,
    create_tables,
    create_indexes,
    initialize_database,
)
from .users import UserRepository
from .workspaces import WorkspaceRepository
from .sessions import SessionRepository
from .usage import UsageRepository
from .audit import AuditRepository

__all__ = [
    # Models
    "Role",
    "WorkspaceKind",
    "WorkspaceRole",
    "SessionMode",
    "TriggerMode",
    "MessageRole",
    "AuditDecision",
    "UserRecord",
    "WorkspaceRecord",
    "WorkspaceMemberRecord",
    "SessionRecord",
    "MessageRecord",
    "WorkspaceMemoryEntry",
    "UsageEntry",
    "AuditEventRecord",
    # Schema
    "setup_connection",
    "create_tables",
    "create_indexes",
    "initialize_database",
    # Repositories
    "UserRepository",
    "WorkspaceRepository",
    "SessionRepository",
    "UsageRepository",
    "AuditRepository",
]
