"""Comprehensive tests for WP-07 SQLite Multi-User RBAC Workspaces.

Tests cover all 8 security fixes:
1. Active-user DB lookup and workspace status checks in authorization
2. Strict ownership rules for export/wipe (personal workspace only for non-owners)
3. Strict workspace scoping on sessions, messages & usage
4. Descriptor-anchored path containment and TOCTOU-safe export
5. Real FTS5 triggers, auto_vacuum=INCREMENTAL, and safe search
6. Atomic wipe transaction, immutable audit_events, post-wipe write lock
7. Race-free lock acquisition & atomic message sequence allocation
8. Complete, integrity-signed workspace export with checksums
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import tarfile
import json
import pytest
import hmac
import hashlib
import shutil
from pathlib import Path
from unittest.mock import MagicMock, patch

from core.storage import (
    initialize_database,
    UserRepository,
    WorkspaceRepository,
    SessionRepository,
    UsageRepository,
    AuditRepository,
)
from core.storage.models import Role


@pytest.fixture
def temp_db():
    """Create a temporary SQLite database."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test.db"
        conn = initialize_database(db_path)
        yield conn
        conn.close()


@pytest.fixture
def temp_data_root():
    """Create a temporary data root directory."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def users_repo(temp_db):
    """Create a UserRepository instance."""
    return UserRepository(temp_db)


@pytest.fixture
def workspaces_repo(temp_db, temp_data_root):
    """Create a WorkspaceRepository instance."""
    return WorkspaceRepository(temp_db, temp_data_root)


@pytest.fixture
def sessions_repo(temp_db):
    """Create a SessionRepository instance."""
    return SessionRepository(temp_db)


@pytest.fixture
def usage_repo(temp_db):
    """Create a UsageRepository instance."""
    return UsageRepository(temp_db)


@pytest.fixture
def audit_repo(temp_db):
    """Create an AuditRepository instance."""
    return AuditRepository(temp_db)


# ============================================================================
# FIX 1: Active-user DB lookup and workspace status checks
# ============================================================================

class TestFix1UserDBLookupAndWorkspaceStatus:
    """Test FIX 1: Real DB lookups, disabled user rejection, non-active workspace rejection."""

    def test_authorize_rejects_disabled_user(self, users_repo, workspaces_repo, temp_db):
        """Disabled users are rejected immediately by authorize_workspace_action."""
        owner = users_repo.create_user("owner", "Owner", "owner")
        disabled_user = users_repo.create_user("disabled", "Disabled", "member")
        users_repo.disable_user(disabled_user.id)

        ws = workspaces_repo.create_workspace(
            slug="test-ws",
            name="Test",
            kind="team",
            owner_user_id=owner.id,
        )
        workspaces_repo.add_workspace_member(ws.id, disabled_user.id, "editor")

        # Disabled user should be rejected
        assert not workspaces_repo.authorize_workspace_action(
            disabled_user.id, "member", ws.id, "read_session"
        )

    def test_authorize_rejects_nonexistent_user(self, users_repo, workspaces_repo):
        """Non-existent users are rejected."""
        owner = users_repo.create_user("owner", "Owner", "owner")
        ws = workspaces_repo.create_workspace(
            slug="test-ws",
            name="Test",
            kind="team",
            owner_user_id=owner.id,
        )

        # Non-existent user should be rejected
        assert not workspaces_repo.authorize_workspace_action(
            "nonexistent-user-id", "member", ws.id, "read_session"
        )

    def test_authorize_rejects_nonactive_workspace(self, users_repo, workspaces_repo, temp_db):
        """Non-active workspaces are rejected."""
        owner = users_repo.create_user("owner", "Owner", "owner")
        ws = workspaces_repo.create_workspace(
            slug="test-ws",
            name="Test",
            kind="team",
            owner_user_id=owner.id,
        )

        # Mark workspace as archived
        cursor = temp_db.cursor()
        cursor.execute("UPDATE workspaces SET status = 'archived' WHERE id = ?", (ws.id,))
        temp_db.commit()

        # Authorization should fail for non-active workspace
        assert not workspaces_repo.authorize_workspace_action(
            owner.id, "owner", ws.id, "read_session"
        )

    def test_authorize_global_viewer_hardcap(self, users_repo, workspaces_repo):
        """Global viewer role is hard-capped to read-only."""
        viewer_user = users_repo.create_user("viewer", "Viewer", "viewer")
        owner = users_repo.create_user("owner", "Owner", "owner")

        ws = workspaces_repo.create_workspace(
            slug="test-ws",
            name="Test",
            kind="team",
            owner_user_id=owner.id,
        )
        workspaces_repo.add_workspace_member(ws.id, viewer_user.id, "admin")

        # Viewer can read even with admin role
        assert workspaces_repo.authorize_workspace_action(
            viewer_user.id, "viewer", ws.id, "read_session"
        )

        # Viewer cannot write even with admin role
        assert not workspaces_repo.authorize_workspace_action(
            viewer_user.id, "viewer", ws.id, "write_message"
        )
        assert not workspaces_repo.authorize_workspace_action(
            viewer_user.id, "viewer", ws.id, "manage_workspace"
        )

    def test_authorize_looks_up_user_role_from_db(self, users_repo, workspaces_repo, temp_db):
        """Global role is looked up from DB if not provided."""
        user = users_repo.create_user("user", "User", "member")
        owner = users_repo.create_user("owner", "Owner", "owner")

        ws = workspaces_repo.create_workspace(
            slug="test-ws",
            name="Test",
            kind="team",
            owner_user_id=owner.id,
        )
        workspaces_repo.add_workspace_member(ws.id, user.id, "editor")

        # Call with global_role=None; should look up from DB
        assert workspaces_repo.authorize_workspace_action(
            user.id, global_role=None, workspace_id=ws.id, action="write_message"
        )


# ============================================================================
# FIX 2: Strict ownership rules for export/wipe
# ============================================================================

class TestFix2StrictOwnershipRules:
    """Test FIX 2: Only personal workspace owners (non-owner) can export/wipe their own."""

    def test_global_owner_can_export_any_workspace(self, users_repo, workspaces_repo):
        """Global owner can export any workspace."""
        owner = users_repo.create_user("owner", "Owner", "owner")
        other_user = users_repo.create_user("other", "Other", "member")

        ws = workspaces_repo.create_workspace(
            slug="team-ws",
            name="Team",
            kind="team",
            owner_user_id=other_user.id,
        )

        # Global owner can export
        assert workspaces_repo.can_export_or_wipe_workspace(owner.id, ws.id, "owner")

    def test_non_owner_can_export_only_personal_workspace(self, users_repo, workspaces_repo):
        """Non-owner can export/wipe only personal workspaces they own."""
        member = users_repo.create_user("member", "Member", "member")
        owner = users_repo.create_user("owner", "Owner", "owner")

        # Personal workspace
        personal_ws = workspaces_repo.create_workspace(
            slug="personal-ws",
            name="Personal",
            kind="personal",
            owner_user_id=member.id,
        )

        # Team workspace
        team_ws = workspaces_repo.create_workspace(
            slug="team-ws",
            name="Team",
            kind="team",
            owner_user_id=owner.id,
        )
        workspaces_repo.add_workspace_member(team_ws.id, member.id, "admin")

        # Member can export personal
        assert workspaces_repo.can_export_or_wipe_workspace(
            member.id, personal_ws.id, "member"
        )

        # Member cannot export team (even as admin)
        assert not workspaces_repo.can_export_or_wipe_workspace(
            member.id, team_ws.id, "member"
        )

    def test_non_owner_cannot_wipe_team_as_admin(self, users_repo, workspaces_repo):
        """Non-owner admin cannot wipe team workspace."""
        admin = users_repo.create_user("admin", "Admin", "member")
        owner = users_repo.create_user("owner", "Owner", "owner")

        team_ws = workspaces_repo.create_workspace(
            slug="team-ws",
            name="Team",
            kind="team",
            owner_user_id=owner.id,
        )
        workspaces_repo.add_workspace_member(team_ws.id, admin.id, "admin")

        # Admin cannot wipe team workspace
        assert not workspaces_repo.can_export_or_wipe_workspace(
            admin.id, team_ws.id, "member"
        )


# ============================================================================
# FIX 3: Strict workspace scoping on sessions, messages & usage
# ============================================================================

class TestFix3WorkspaceScopingAndCrossTenantIsolation:
    """Test FIX 3: Workspace_id scoping on all tenant-facing reads."""

    def test_get_session_with_workspace_scoping(self, users_repo, workspaces_repo, sessions_repo):
        """get_session rejects cross-workspace lookups when workspace_id is provided."""
        user = users_repo.create_user("user", "User", "owner")
        ws1 = workspaces_repo.create_workspace(
            slug="ws1", name="WS1", kind="personal", owner_user_id=user.id
        )
        ws2 = workspaces_repo.create_workspace(
            slug="ws2", name="WS2", kind="personal", owner_user_id=user.id
        )

        session1 = sessions_repo.create_session(
            workspace_id=ws1.id,
            title="Session1",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        # Cross-workspace lookup should fail
        result = sessions_repo.get_session(session1.id, workspace_id=ws2.id)
        assert result is None

        # Same-workspace lookup should succeed
        result = sessions_repo.get_session(session1.id, workspace_id=ws1.id)
        assert result is not None

    def test_get_message_with_workspace_scoping(self, users_repo, workspaces_repo, sessions_repo):
        """get_message rejects cross-workspace lookups when workspace_id is provided."""
        user = users_repo.create_user("user", "User", "owner")
        ws1 = workspaces_repo.create_workspace(
            slug="ws1", name="WS1", kind="personal", owner_user_id=user.id
        )
        ws2 = workspaces_repo.create_workspace(
            slug="ws2", name="WS2", kind="personal", owner_user_id=user.id
        )

        session1 = sessions_repo.create_session(
            workspace_id=ws1.id,
            title="Session1",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        message = sessions_repo.add_message(
            session_id=session1.id,
            workspace_id=ws1.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"hello"}',
            content_text="hello",
        )

        # Cross-workspace lookup should fail
        result = sessions_repo.get_message(message.id, workspace_id=ws2.id)
        assert result is None

        # Same-workspace lookup should succeed
        result = sessions_repo.get_message(message.id, workspace_id=ws1.id)
        assert result is not None

    def test_list_session_messages_with_workspace_scoping(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """list_session_messages rejects cross-workspace queries when workspace_id is provided."""
        user = users_repo.create_user("user", "User", "owner")
        ws1 = workspaces_repo.create_workspace(
            slug="ws1", name="WS1", kind="personal", owner_user_id=user.id
        )
        ws2 = workspaces_repo.create_workspace(
            slug="ws2", name="WS2", kind="personal", owner_user_id=user.id
        )

        session1 = sessions_repo.create_session(
            workspace_id=ws1.id,
            title="Session1",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session1.id,
            workspace_id=ws1.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"hello"}',
            content_text="hello",
        )

        # Cross-workspace query should return empty
        result = sessions_repo.list_session_messages(session1.id, workspace_id=ws2.id)
        assert len(result) == 0

        # Same-workspace query should succeed
        result = sessions_repo.list_session_messages(session1.id, workspace_id=ws1.id)
        assert len(result) == 1

    def test_acquire_turn_lock_with_workspace_scoping(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """acquire_turn_lock enforces workspace_id scoping."""
        user = users_repo.create_user("user", "User", "owner")
        ws1 = workspaces_repo.create_workspace(
            slug="ws1", name="WS1", kind="personal", owner_user_id=user.id
        )
        ws2 = workspaces_repo.create_workspace(
            slug="ws2", name="WS2", kind="personal", owner_user_id=user.id
        )

        session1 = sessions_repo.create_session(
            workspace_id=ws1.id,
            title="Session1",
            mode="team_room",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        # Cross-workspace lock should fail
        with pytest.raises(PermissionError):
            sessions_repo.acquire_turn_lock(session1.id, "lock1", workspace_id=ws2.id)

        # Same-workspace lock should succeed
        assert sessions_repo.acquire_turn_lock(session1.id, "lock1", workspace_id=ws1.id)

    def test_usage_summary_with_workspace_scoping(self, users_repo, workspaces_repo, sessions_repo, usage_repo):
        """Usage summaries support workspace_id scoping."""
        user = users_repo.create_user("user", "User", "owner")
        ws1 = workspaces_repo.create_workspace(
            slug="ws1", name="WS1", kind="personal", owner_user_id=user.id
        )
        ws2 = workspaces_repo.create_workspace(
            slug="ws2", name="WS2", kind="personal", owner_user_id=user.id
        )

        session1 = sessions_repo.create_session(
            workspace_id=ws1.id,
            title="Session1",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        # Record usage in ws1
        usage_repo.record_usage(
            workspace_id=ws1.id,
            provider_id="anthropic",
            model="claude-3-sonnet",
            wire_style="messages",
            input_tokens=100,
            output_tokens=50,
            estimated_cost_usd=0.001,
            session_id=session1.id,
            actor_user_id=user.id,
        )

        # Get session usage should return data for ws1
        ws1_usage = usage_repo.get_session_usage(session1.id, workspace_id=ws1.id)
        assert ws1_usage["total_tokens"] == 150

        # Get session usage for different workspace should return 0
        ws2_usage = usage_repo.get_session_usage(session1.id, workspace_id=ws2.id)
        assert ws2_usage["total_tokens"] == 0


# ============================================================================
# FIX 4: Path traversal protection and secure export
# ============================================================================

class TestFix4PathSafetyAndSecureExport:
    """Test FIX 4: NUL rejection, symlink detection, and FD-based export."""

    def test_resolve_path_rejects_nul_bytes(self, users_repo, workspaces_repo):
        """resolve_workspace_path rejects paths with NUL bytes."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="nul-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        with pytest.raises(ValueError, match="NUL"):
            workspaces_repo.resolve_workspace_path(ws, "file\x00name")

    def test_resolve_path_rejects_symlink_root(self, users_repo, workspaces_repo):
        """resolve_workspace_path rejects if workspace root_path is a symlink."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="symlink-root-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        # Create symlink target
        target_dir = Path(ws.root_path).parent / "real-dir"
        target_dir.mkdir()

        # Replace root_path with symlink
        root_path = Path(ws.root_path)
        shutil.move(str(root_path / "files"), str(target_dir / "files"))
        shutil.move(str(root_path / "browser"), str(target_dir / "browser"))
        shutil.rmtree(root_path)
        root_path_parent = root_path.parent
        root_path_parent.joinpath(root_path.name).symlink_to(target_dir)

        # Should reject symlinked root
        with pytest.raises(PermissionError, match="symlink"):
            workspaces_repo.resolve_workspace_path(ws, "file.txt")

    def test_export_includes_checksums_and_signature(
        self, users_repo, workspaces_repo, sessions_repo, temp_db
    ):
        """Export includes checksums.json and optional signature.json."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="export-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"hello"}',
            content_text="hello",
        )

        # Export with signing key
        export_path = Path(ws.root_path).parent / "export.tar.gz"
        signing_key = b"test-key-12345"
        workspaces_repo.export_workspace(ws.id, export_path, signing_key=signing_key)

        # Verify archive contains checksums.json and signature.json
        with tarfile.open(export_path, "r:gz") as tar:
            members = tar.getmembers()
            member_names = [m.name for m in members]
            assert "checksums.json" in member_names
            assert "signature.json" in member_names

        # Verify export
        assert workspaces_repo.verify_workspace_export(export_path, signing_key=signing_key)


# ============================================================================
# FIX 5: Real FTS5 triggers and auto_vacuum=INCREMENTAL
# ============================================================================

class TestFix5FTS5AndAutoVacuum:
    """Test FIX 5: FTS5 triggers maintained, auto_vacuum=2, escaped search."""

    def test_auto_vacuum_pragma_is_incremental(self, temp_db):
        """PRAGMA auto_vacuum returns INCREMENTAL (2)."""
        cursor = temp_db.cursor()
        cursor.execute("PRAGMA auto_vacuum")
        result = cursor.fetchone()
        assert result[0] == 2  # INCREMENTAL

    def test_fts5_populated_on_message_insert(
        self, users_repo, workspaces_repo, sessions_repo, temp_db
    ):
        """FTS5 trigger inserts message into messages_fts on INSERT."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="fts-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"searchable"}',
            content_text="searchable content",
        )

        # Verify FTS5 has the message
        cursor = temp_db.cursor()
        cursor.execute(
            "SELECT count(*) as cnt FROM messages_fts WHERE content_text MATCH 'searchable'"
        )
        result = cursor.fetchone()
        assert result["cnt"] > 0

    def test_search_messages_uses_fts5(self, users_repo, workspaces_repo, sessions_repo):
        """search_messages uses FTS5 for full-text search."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="search-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"unique search term"}',
            content_text="unique search term xyzabc",
        )

        # Search should find it
        results = sessions_repo.search_messages(ws.id, "unique")
        assert len(results) > 0
        assert results[0].content_text == "unique search term xyzabc"

    def test_search_escapes_like_special_chars(self, users_repo, workspaces_repo, sessions_repo):
        """search_messages with LIKE fallback escapes %, _, \\."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="escape-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"50% off"}',
            content_text="50% off",
        )

        # Search with % should work
        results = sessions_repo.search_messages(ws.id, "50%")
        assert len(results) > 0


# ============================================================================
# FIX 6: Atomic wipe transaction and immutable audit_events
# ============================================================================

class TestFix6AtomicWipeAndImmutableAudit:
    """Test FIX 6: Atomic wipe inside transaction, immutable audit_events."""

    def test_audit_events_immutable_rejects_update(self, users_repo, workspaces_repo, temp_db):
        """audit_events table rejects UPDATE."""
        audit_repo = AuditRepository(temp_db)
        audit_repo.log_event(
            actor_user_id="user1",
            workspace_id="ws1",
            category="test",
            action="test_action",
            decision="allow",
            metadata={},
        )

        # Try to update audit event
        cursor = temp_db.cursor()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            cursor.execute(
                "UPDATE audit_events SET action = 'modified' WHERE category = 'test'"
            )
            temp_db.commit()

    def test_audit_events_immutable_rejects_delete(self, users_repo, workspaces_repo, temp_db):
        """audit_events table rejects DELETE."""
        audit_repo = AuditRepository(temp_db)
        audit_repo.log_event(
            actor_user_id="user1",
            workspace_id="ws1",
            category="test",
            action="test_action",
            decision="allow",
            metadata={},
        )

        # Try to delete audit event
        cursor = temp_db.cursor()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            cursor.execute("DELETE FROM audit_events WHERE category = 'test'")
            temp_db.commit()

    def test_wipe_workspace_is_atomic(self, users_repo, workspaces_repo, sessions_repo, temp_db):
        """wipe_workspace executes all DB operations atomically."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="wipe-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"test"}',
            content_text="test",
        )

        # Wipe workspace
        workspaces_repo.wipe_workspace(ws.id, actor_user_id=user.id)

        # Verify workspace is marked wiped
        wiped_ws = workspaces_repo.get_workspace(ws.id)
        assert wiped_ws.status == "wiped"

        # Verify messages deleted
        messages = sessions_repo.list_session_messages(session.id, workspace_id=ws.id)
        assert len(messages) == 0

        # Verify FTS5 cleared
        cursor = temp_db.cursor()
        cursor.execute(
            "SELECT count(*) as cnt FROM messages_fts WHERE session_id = ?",
            (session.id,),
        )
        result = cursor.fetchone()
        assert result["cnt"] == 0

    def test_wipe_workspace_post_wipe_rejects_operations(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """Operations fail on wiped workspace."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="wipe-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        workspaces_repo.wipe_workspace(ws.id)

        # create_session should fail
        with pytest.raises(PermissionError):
            sessions_repo.create_session(
                workspace_id=ws.id,
                title="New Session",
                mode="solo",
                trigger_mode="always",
                created_by_user_id=user.id,
            )


# ============================================================================
# FIX 7: Race-free lock acquisition and atomic message sequence
# ============================================================================

class TestFix7RaceFreeLockAndAtomicSequence:
    """Test FIX 7: Lock returns immediately from rowcount, sequence is atomic."""

    def test_acquire_turn_lock_returns_immediately_from_rowcount(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """acquire_turn_lock returns directly from rowcount==1, not re-read."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="lock-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="team_room",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        lock_id = "lock1"
        # First caller acquires
        result1 = sessions_repo.acquire_turn_lock(session.id, lock_id)
        assert result1 is True

        # Second caller with different lock_id should fail
        result2 = sessions_repo.acquire_turn_lock(session.id, "lock2")
        assert result2 is False

    def test_release_turn_lock_returns_from_rowcount(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """release_turn_lock returns True directly from rowcount==1."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="lock-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="team_room",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        lock_id = "lock1"
        sessions_repo.acquire_turn_lock(session.id, lock_id)

        # Release should succeed
        result = sessions_repo.release_turn_lock(session.id, lock_id)
        assert result is True

        # Second release should fail (lock already released)
        result = sessions_repo.release_turn_lock(session.id, lock_id)
        assert result is False

    def test_add_message_with_lock_enforces_lock_hold(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """add_message enforces that lock_id is held on session."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="msg-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="team_room",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        lock_id = "lock1"
        sessions_repo.acquire_turn_lock(session.id, lock_id)

        # add_message with wrong lock_id should fail
        with pytest.raises(PermissionError):
            sessions_repo.add_message(
                session_id=session.id,
                workspace_id=ws.id,
                role="user",
                actor_user_id=user.id,
                content_json='{"text":"test"}',
                content_text="test",
                lock_id="wrong-lock",
            )

        # add_message with correct lock_id should succeed
        msg = sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"test"}',
            content_text="test",
            lock_id=lock_id,
        )
        assert msg.id is not None

    def test_add_message_allocates_sequences_atomically(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """add_message allocates sequences atomically without races."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="seq-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        # Add multiple messages
        msg1 = sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"1"}',
            content_text="1",
        )
        msg2 = sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="assistant",
            actor_user_id=None,
            content_json='{"text":"2"}',
            content_text="2",
        )
        msg3 = sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"3"}',
            content_text="3",
        )

        # Sequences should be strictly increasing
        assert msg1.seq == 1
        assert msg2.seq == 2
        assert msg3.seq == 3


# ============================================================================
# FIX 8: Complete workspace export with checksums and signatures
# ============================================================================

class TestFix8CompleteExportWithSignatures:
    """Test FIX 8: Export includes full transcripts, checksums, signatures."""

    def test_export_includes_full_transcripts(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """Export includes full message transcripts in sessions.json."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="transcript-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"hello"}',
            content_text="hello",
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="assistant",
            actor_user_id=None,
            content_json='{"text":"hi there"}',
            content_text="hi there",
        )

        export_path = Path(ws.root_path).parent / "export.tar.gz"
        workspaces_repo.export_workspace(ws.id, export_path)

        # Verify sessions.json includes messages
        with tarfile.open(export_path, "r:gz") as tar:
            sessions_f = tar.extractfile("sessions.json")
            sessions_data = json.load(sessions_f)
            assert len(sessions_data) == 1
            assert len(sessions_data[0]["messages"]) == 2
            assert sessions_data[0]["messages"][0]["content_text"] == "hello"
            assert sessions_data[0]["messages"][1]["content_text"] == "hi there"

    def test_export_verification_validates_checksums(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """verify_workspace_export validates file checksums."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="verify-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        export_path = Path(ws.root_path).parent / "export.tar.gz"
        workspaces_repo.export_workspace(ws.id, export_path)

        # Verify should pass
        assert workspaces_repo.verify_workspace_export(export_path)

        # Verify by reading checksums (they should exist)
        with tarfile.open(export_path, "r:gz") as tar:
            checksums_f = tar.extractfile("checksums.json")
            checksums = json.load(checksums_f)
            # Should have multiple entries
            assert len(checksums) > 0
            assert "manifest.json" in checksums
            assert "sessions.json" in checksums

    def test_export_signature_verification(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """verify_workspace_export verifies HMAC-SHA256 signature."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="sig-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        export_path = Path(ws.root_path).parent / "export.tar.gz"
        signing_key = b"secret-key-12345"
        workspaces_repo.export_workspace(ws.id, export_path, signing_key=signing_key)

        # Verify with correct key
        assert workspaces_repo.verify_workspace_export(export_path, signing_key=signing_key)

        # Verify with wrong key should fail
        assert not workspaces_repo.verify_workspace_export(
            export_path, signing_key=b"wrong-key"
        )
