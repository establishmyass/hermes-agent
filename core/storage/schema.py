"""SQLite WAL schema setup for multi-user RBAC workspaces.

Handles connection setup, PRAGMAs, idempotent schema creation, and FTS5 indexing.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


def setup_connection(db_path: str | Path, *, check_same_thread: bool = True) -> sqlite3.Connection:
    """
    Open or create a SQLite database with WAL mode and foreign keys enabled.

    Args:
        db_path: Path to the database file.
        check_same_thread: Pass False when callers serialize access with a lock across server threads.

    Returns:
        sqlite3.Connection configured with WAL, foreign keys, and auto-vacuum.
    """
    if sqlite3.sqlite_version_info < (3, 42, 0):
        raise sqlite3.NotSupportedError("WP-07 requires SQLite 3.42 or later for FTS5 secure deletion")
    conn = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=check_same_thread)
    conn.row_factory = sqlite3.Row

    # Enable essential PRAGMAs
    # CRITICAL: Set auto_vacuum BEFORE creating any tables on fresh DB
    conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA secure_delete=ON")
    conn.execute("PRAGMA recursive_triggers=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA cache_size=10000")
    conn.execute("PRAGMA temp_store=MEMORY")

    return conn


@contextmanager
def immediate_transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Acquire the writer lock before checking the state that permits the write."""
    conn.execute("BEGIN IMMEDIATE")
    with conn:
        yield


_TABLE_DEFINITIONS = {
    "workspaces": """(
        id TEXT PRIMARY KEY,
        slug TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('personal', 'team', 'engagement')),
        owner_user_id TEXT NOT NULL REFERENCES users(id),
        root_path TEXT NOT NULL,
        browser_profile_path TEXT NOT NULL,
        memory_namespace TEXT NOT NULL,
        default_model_group TEXT NOT NULL DEFAULT 'main',
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived', 'wiping', 'wiped')),
        created_at REAL NOT NULL
    )""",
    "sessions": """(
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        mode TEXT NOT NULL CHECK (mode IN ('solo', 'team_room')),
        trigger_mode TEXT NOT NULL CHECK (trigger_mode IN ('always', 'mention')),
        created_by_user_id TEXT NOT NULL REFERENCES users(id),
        active_turn_lock_id TEXT,
        active_turn_lock_owner_id TEXT REFERENCES users(id),
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL,
        UNIQUE (id, workspace_id)
    )""",
    "messages": """(
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        role TEXT NOT NULL,
        actor_user_id TEXT,
        content_json TEXT NOT NULL,
        content_text TEXT NOT NULL DEFAULT '',
        tool_calls_json TEXT,
        created_at REAL NOT NULL,
        UNIQUE (session_id, seq),
        FOREIGN KEY (session_id, workspace_id) REFERENCES sessions(id, workspace_id) ON DELETE CASCADE
    )""",
    "usage_ledger": """(
        id TEXT PRIMARY KEY,
        session_id TEXT,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        actor_user_id TEXT,
        provider_id TEXT NOT NULL,
        model TEXT NOT NULL,
        wire_style TEXT NOT NULL,
        task TEXT NOT NULL DEFAULT 'main',
        input_tokens INTEGER NOT NULL DEFAULT 0,
        output_tokens INTEGER NOT NULL DEFAULT 0,
        cache_read_tokens INTEGER NOT NULL DEFAULT 0,
        cache_write_tokens INTEGER NOT NULL DEFAULT 0,
        reasoning_tokens INTEGER NOT NULL DEFAULT 0,
        estimated_cost_usd REAL NOT NULL DEFAULT 0.0,
        created_at REAL NOT NULL,
        FOREIGN KEY (session_id, workspace_id) REFERENCES sessions(id, workspace_id) ON DELETE CASCADE
    )""",
}


def create_tables(conn: sqlite3.Connection) -> None:
    """Create and commit the WP-07 tables and their secure FTS5 configuration."""
    with conn:
        _create_tables(conn)


def _create_tables(conn: sqlite3.Connection) -> None:
    cursor = conn.cursor()

    # Users table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('owner', 'member', 'viewer')),
        auth_credentials_json TEXT NOT NULL DEFAULT '{}',
        totp_secret_enc TEXT,
        token_budget_monthly INTEGER,
        usd_budget_monthly REAL,
        disabled_at REAL,
        created_at REAL NOT NULL
    )
    """)

    for table, definition in _TABLE_DEFINITIONS.items():
        cursor.execute(f"CREATE TABLE IF NOT EXISTS {table} {definition}")

    # Workspace members table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS workspace_members (
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        workspace_role TEXT NOT NULL CHECK (workspace_role IN ('admin', 'editor', 'viewer')),
        added_at REAL NOT NULL,
        PRIMARY KEY (workspace_id, user_id)
    )
    """)

    # Messages FTS5 external-content virtual table
    cursor.execute("""
    CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
        content_text,
        workspace_id UNINDEXED,
        session_id UNINDEXED,
        content='messages',
        content_rowid='rowid'
    )
    """)

    cursor.execute("INSERT INTO messages_fts(messages_fts, rank) VALUES('secure-delete', 1)")

    # Workspace memory table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS workspace_memory (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        key TEXT NOT NULL,
        content TEXT NOT NULL,
        updated_by_user_id TEXT,
        updated_at REAL NOT NULL,
        UNIQUE (workspace_id, key)
    )
    """)

    # Audit events table (append-only)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        actor_user_id TEXT,
        workspace_id TEXT,
        category TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT,
        decision TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at REAL NOT NULL
    )
    """)


def create_triggers(conn: sqlite3.Connection) -> None:
    """
    Create SQLite triggers for audit immutability and FTS5 maintenance.

    Args:
        conn: sqlite3 connection.
    """
    cursor = conn.cursor()

    # Audit events are immutable: prevent UPDATE, DELETE, and INSERT OR REPLACE overwrite
    cursor.execute("""
    CREATE TRIGGER IF NOT EXISTS audit_events_no_update
    BEFORE UPDATE ON audit_events
    BEGIN
        SELECT RAISE(ABORT, 'audit_events is immutable');
    END
    """)

    cursor.execute("""
    CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
    BEFORE DELETE ON audit_events
    BEGIN
        SELECT RAISE(ABORT, 'audit_events is immutable');
    END
    """)

    cursor.execute("""
    CREATE TRIGGER IF NOT EXISTS audit_events_no_replace
    BEFORE INSERT ON audit_events
    WHEN EXISTS (SELECT 1 FROM audit_events WHERE id = NEW.id)
    BEGIN
        SELECT RAISE(ABORT, 'audit_events is immutable');
    END
    """)

    # FTS5 external-content triggers (official SQLite FTS5 delete-command syntax)
    cursor.execute("""
    CREATE TRIGGER IF NOT EXISTS messages_ai
    AFTER INSERT ON messages
    BEGIN
        INSERT INTO messages_fts(rowid, content_text, workspace_id, session_id)
        VALUES (new.rowid, new.content_text, new.workspace_id, new.session_id);
    END
    """)

    cursor.execute("""
    CREATE TRIGGER IF NOT EXISTS messages_ad
    AFTER DELETE ON messages
    BEGIN
        INSERT INTO messages_fts(messages_fts, rowid, content_text, workspace_id, session_id)
        VALUES ('delete', old.rowid, old.content_text, old.workspace_id, old.session_id);
    END
    """)

    cursor.execute("""
    CREATE TRIGGER IF NOT EXISTS messages_au
    AFTER UPDATE ON messages
    BEGIN
        INSERT INTO messages_fts(messages_fts, rowid, content_text, workspace_id, session_id)
        VALUES ('delete', old.rowid, old.content_text, old.workspace_id, old.session_id);
        INSERT INTO messages_fts(rowid, content_text, workspace_id, session_id)
        VALUES (new.rowid, new.content_text, new.workspace_id, new.session_id);
    END
    """)


def create_indexes(conn: sqlite3.Connection) -> None:
    """
    Create indexes for common query patterns.

    Args:
        conn: sqlite3 connection.
    """
    cursor = conn.cursor()

    # Workspace indexes
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_workspaces_owner
    ON workspaces(owner_user_id)
    """)

    # Workspace members indexes
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_workspace_members_user
    ON workspace_members(user_id)
    """)

    # Sessions indexes
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_sessions_workspace
    ON sessions(workspace_id)
    """)

    # Messages indexes
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_messages_session
    ON messages(session_id)
    """)
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_messages_workspace
    ON messages(workspace_id)
    """)
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_messages_created
    ON messages(created_at)
    """)

    # Workspace memory indexes
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_workspace_memory_workspace_key
    ON workspace_memory(workspace_id, key)
    """)

    # Usage ledger indexes
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_usage_ledger_workspace
    ON usage_ledger(workspace_id)
    """)
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_usage_ledger_session
    ON usage_ledger(session_id)
    """)
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_usage_ledger_actor
    ON usage_ledger(actor_user_id)
    """)
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_usage_ledger_created
    ON usage_ledger(created_at)
    """)

    # Audit events indexes
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_audit_events_workspace
    ON audit_events(workspace_id)
    """)
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_audit_events_actor
    ON audit_events(actor_user_id)
    """)
    cursor.execute("""
    CREATE INDEX IF NOT EXISTS idx_audit_events_created
    ON audit_events(created_at)
    """)


def _upgrade_legacy_tables(conn: sqlite3.Connection) -> None:
    # Child tables keep their original FK targets throughout the SQLite table rebuild.
    for trigger in ("messages_ai", "messages_ad", "messages_au"):
        conn.execute(f"DROP TRIGGER IF EXISTS {trigger}")
    conn.execute("DROP TABLE IF EXISTS messages_fts")
    for table, definition in _TABLE_DEFINITIONS.items():
        conn.execute(f"CREATE TABLE {table}_v2 {definition}")
        source_columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        columns = ", ".join(
            row["name"] for row in conn.execute(f"PRAGMA table_info({table}_v2)") if row["name"] in source_columns
        )
        conn.execute(f"INSERT INTO {table}_v2 ({columns}) SELECT {columns} FROM {table}")
        conn.execute(f"DROP TABLE {table}")
        conn.execute(f"ALTER TABLE {table}_v2 RENAME TO {table}")


def initialize_database(db_path: str | Path, *, check_same_thread: bool = True) -> sqlite3.Connection:
    """Create or atomically upgrade a WP-07 database. FTS5 secure deletion needs SQLite 3.42+."""
    conn = setup_connection(db_path, check_same_thread=check_same_thread)
    try:
        # SQLite requires foreign_keys to be disabled outside the rebuild transaction.
        conn.execute("PRAGMA foreign_keys=OFF")
        with immediate_transaction(conn):
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > 3:
                raise ValueError(f"Unsupported WP-07 schema version: {version}")
            if version < 2:
                legacy = conn.execute(
                    "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='workspaces'"
                ).fetchone()
                if legacy:
                    _upgrade_legacy_tables(conn)
                _create_tables(conn)
                create_triggers(conn)
                create_indexes(conn)
                if legacy:
                    conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')")
                    if conn.execute("PRAGMA foreign_key_check").fetchone():
                        raise sqlite3.IntegrityError("Legacy WP-07 data violates workspace foreign keys")
            elif version == 2:
                # Keep live tokens. Only a global owner can release an unattributed lock.
                columns = {row["name"] for row in conn.execute("PRAGMA table_info(sessions)")}
                if "active_turn_lock_owner_id" not in columns:
                    conn.execute("ALTER TABLE sessions ADD COLUMN active_turn_lock_owner_id TEXT REFERENCES users(id)")
            if version < 3:
                conn.execute("PRAGMA user_version=3")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn
    except BaseException:
        conn.close()
        raise
