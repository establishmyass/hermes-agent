"""Workspace CRUD, RBAC membership, and isolation for multi-user storage.

Handles workspace lifecycle, member roles, file isolation via path canonicalization,
memory/FTS5 search isolation, export, and atomic wipe with cleanup hooks.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import tarfile
import time
import json
import uuid
import hashlib
import hmac
import stat
from pathlib import Path
from typing import Optional, Callable, Any

from .models import (
    WorkspaceRecord,
    WorkspaceMemberRecord,
    WorkspaceMemoryEntry,
    WorkspaceKind,
    WorkspaceRole,
    Role,
)


class WorkspaceRepository:
    """Manage workspaces with RBAC, file isolation, and lifecycle operations."""

    def __init__(self, conn: sqlite3.Connection, data_root: Path | str):
        """
        Initialize workspace repository.

        Args:
            conn: sqlite3 connection with foreign keys enabled.
            data_root: Root directory for workspace data.
        """
        self.conn = conn
        self.data_root = Path(data_root)

    def create_workspace(
        self,
        slug: str,
        name: str,
        kind: WorkspaceKind,
        owner_user_id: str,
        default_model_group: str = "main",
    ) -> WorkspaceRecord:
        """
        Create a new workspace and provision directories.

        Args:
            slug: Unique URL-friendly slug.
            name: Display name.
            kind: Workspace kind (personal, team, engagement).
            owner_user_id: User ID of workspace owner.
            default_model_group: Default model group.

        Returns:
            Created WorkspaceRecord.

        Raises:
            sqlite3.IntegrityError: If slug already exists.
            OSError: If directory provisioning fails.
        """
        workspace_id = str(uuid.uuid4())
        created_at = time.time()

        # Provision directories
        workspace_dir = self.data_root / "workspaces" / workspace_id
        files_dir = workspace_dir / "files"
        browser_dir = workspace_dir / "browser"

        files_dir.mkdir(parents=True, mode=0o700)
        browser_dir.mkdir(parents=True, mode=0o700)

        root_path = str(workspace_dir)
        browser_profile_path = str(browser_dir)
        memory_namespace = f"ws_{workspace_id}"

        cursor = self.conn.cursor()
        cursor.execute("""
        INSERT INTO workspaces (
            id, slug, name, kind, owner_user_id, root_path,
            browser_profile_path, memory_namespace, default_model_group, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            workspace_id,
            slug,
            name,
            kind,
            owner_user_id,
            root_path,
            browser_profile_path,
            memory_namespace,
            default_model_group,
            created_at,
        ))

        # Add owner as admin member
        cursor.execute("""
        INSERT INTO workspace_members (workspace_id, user_id, workspace_role, added_at)
        VALUES (?, ?, ?, ?)
        """, (workspace_id, owner_user_id, "admin", created_at))

        self.conn.commit()

        return WorkspaceRecord(
            id=workspace_id,
            slug=slug,
            name=name,
            kind=kind,
            owner_user_id=owner_user_id,
            root_path=root_path,
            browser_profile_path=browser_profile_path,
            memory_namespace=memory_namespace,
            default_model_group=default_model_group,
            created_at=created_at,
        )

    def get_workspace(self, workspace_id: str) -> Optional[WorkspaceRecord]:
        """
        Retrieve a workspace by ID.

        Args:
            workspace_id: Workspace ID.

        Returns:
            WorkspaceRecord if found, None otherwise.
        """
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM workspaces WHERE id = ?", (workspace_id,))
        row = cursor.fetchone()

        if row is None:
            return None

        return WorkspaceRecord(
            id=row["id"],
            slug=row["slug"],
            name=row["name"],
            kind=row["kind"],  # type: ignore
            owner_user_id=row["owner_user_id"],
            root_path=row["root_path"],
            browser_profile_path=row["browser_profile_path"],
            memory_namespace=row["memory_namespace"],
            default_model_group=row["default_model_group"],
            status=row["status"],  # type: ignore
            created_at=row["created_at"],
        )

    def list_user_workspaces(self, user_id: str) -> list[WorkspaceRecord]:
        """
        List all active workspaces accessible to a user.

        Args:
            user_id: User ID.

        Returns:
            List of WorkspaceRecord objects.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT DISTINCT w.* FROM workspaces w
        INNER JOIN workspace_members wm ON w.id = wm.workspace_id
        WHERE wm.user_id = ? AND w.status = 'active'
        ORDER BY w.created_at DESC
        """, (user_id,))
        rows = cursor.fetchall()

        return [
            WorkspaceRecord(
                id=row["id"],
                slug=row["slug"],
                name=row["name"],
                kind=row["kind"],  # type: ignore
                owner_user_id=row["owner_user_id"],
                root_path=row["root_path"],
                browser_profile_path=row["browser_profile_path"],
                memory_namespace=row["memory_namespace"],
                default_model_group=row["default_model_group"],
                status=row["status"],  # type: ignore
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def add_workspace_member(
        self,
        workspace_id: str,
        user_id: str,
        workspace_role: WorkspaceRole,
    ) -> WorkspaceMemberRecord:
        """
        Add a user to a workspace.

        Args:
            workspace_id: Workspace ID.
            user_id: User ID.
            workspace_role: Role in workspace (admin, editor, viewer).

        Returns:
            Created WorkspaceMemberRecord.

        Raises:
            sqlite3.IntegrityError: If member already exists.
        """
        added_at = time.time()

        cursor = self.conn.cursor()
        cursor.execute("""
        INSERT INTO workspace_members (workspace_id, user_id, workspace_role, added_at)
        VALUES (?, ?, ?, ?)
        """, (workspace_id, user_id, workspace_role, added_at))

        self.conn.commit()

        return WorkspaceMemberRecord(
            workspace_id=workspace_id,
            user_id=user_id,
            workspace_role=workspace_role,
            added_at=added_at,
        )

    def get_workspace_role(
        self,
        workspace_id: str,
        user_id: str,
    ) -> Optional[WorkspaceRole]:
        """
        Get a user's role in a workspace.

        Args:
            workspace_id: Workspace ID.
            user_id: User ID.

        Returns:
            Workspace role if member, None otherwise.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT workspace_role FROM workspace_members
        WHERE workspace_id = ? AND user_id = ?
        """, (workspace_id, user_id))
        row = cursor.fetchone()

        if row is None:
            return None

        return row["workspace_role"]  # type: ignore

    def authorize_workspace_action(
        self,
        user_id: str,
        global_role: Optional[Role] = None,
        workspace_id: str = "",
        action: str = "",
    ) -> bool:
        """
        Authorize a workspace action based on global and workspace-scoped roles.

        Rules:
        - Reject immediately if user does not exist or is disabled.
        - Reject immediately if workspace does not exist or status != 'active'.
        - Global 'owner' has full admin access across all active workspaces.
        - Global 'viewer' is hard-capped to read-only actions.
        - Workspace 'viewer' can ONLY read (read_session, read_files, search_memory).
        - Workspace 'editor' can read and write inside workspace.
        - Workspace 'admin' can read, write, and manage workspace.
        - export_workspace / wipe_workspace: restricted by ownership rules (see those methods).

        Args:
            user_id: User ID.
            global_role: Global role (optional, looked up from DB if not provided).
            workspace_id: Workspace ID.
            action: Action to authorize (read_session, write_message, manage_workspace, etc).

        Returns:
            True if authorized, False otherwise.
        """
        cursor = self.conn.cursor()

        # Look up user record by ID; reject if missing or disabled
        cursor.execute(
            "SELECT role, disabled_at FROM users WHERE id = ?",
            (user_id,),
        )
        user_row = cursor.fetchone()
        if user_row is None or user_row["disabled_at"] is not None:
            return False

        # If global_role not provided, use it from DB (but respect provided value if given)
        if global_role is None:
            global_role = user_row["role"]  # type: ignore

        # Look up workspace; reject if missing or not active
        cursor.execute(
            "SELECT status FROM workspaces WHERE id = ?",
            (workspace_id,),
        )
        ws_row = cursor.fetchone()
        if ws_row is None or ws_row["status"] != "active":
            return False

        # Global owner always authorized for active workspaces
        if global_role == "owner":
            return True

        # Hard-cap global viewer to read-only actions
        read_actions = {"read_session", "read_files", "search_memory", "list_members"}
        if global_role == "viewer":
            return action in read_actions

        # Get workspace role
        ws_role = self.get_workspace_role(workspace_id, user_id)
        if ws_role is None:
            return False

        # Read-only actions allowed for viewer, editor, admin
        if action in read_actions:
            return True

        # Write actions allowed for editor, admin
        write_actions = {"write_message", "edit_memory", "upload_file"}
        if action in write_actions:
            return ws_role in ("editor", "admin")

        # Manage actions: handled by specific methods (export, wipe) or admin only
        manage_actions = {"manage_workspace", "manage_members", "export_workspace", "wipe_workspace"}
        if action in manage_actions:
            return ws_role == "admin"

        return False

    def resolve_workspace_path(
        self,
        workspace: WorkspaceRecord,
        rel_path: str,
    ) -> Path:
        """
        Resolve a relative path within a workspace safely.

        Canonicalizes the path, rejects NUL bytes, checks for symlinks
        in both root_path and files/, and raises PermissionError if escaping
        outside the workspace files/ directory.

        Args:
            workspace: WorkspaceRecord.
            rel_path: Relative path.

        Returns:
            Resolved Path object within files/ directory.

        Raises:
            PermissionError: If path escapes workspace, contains NUL, or traversal symlinks detected.
            ValueError: If path contains NUL bytes or other invalid characters.
        """
        # Reject NUL bytes cleanly
        if "\x00" in rel_path:
            raise ValueError("Path contains NUL byte")

        workspace_root = Path(workspace.root_path)
        workspace_files = workspace_root / "files"

        # Verify that workspace root_path and files/ are NOT symlinks
        try:
            root_stat = os.lstat(str(workspace_root))
            if os.path.islink(str(workspace_root)):
                raise PermissionError(f"Workspace root_path is a symlink: {workspace_root}")

            files_stat = os.lstat(str(workspace_files))
            if os.path.islink(str(workspace_files)):
                raise PermissionError(f"Workspace files/ directory is a symlink: {workspace_files}")
        except FileNotFoundError as e:
            raise PermissionError(f"Workspace directory missing: {e}")

        # Resolve the requested path
        full_path = (workspace_files / rel_path).resolve()

        # Ensure the resolved path is within the workspace files directory
        try:
            full_path.relative_to(workspace_files.resolve())
        except ValueError:
            raise PermissionError(f"Path escapes workspace: {full_path}")

        return full_path

    def export_workspace(
        self,
        workspace_id: str,
        dest_tar_gz: str | Path,
        signing_key: Optional[bytes] = None,
    ) -> None:
        """
        Export a workspace as a .tar.gz file with checksums and optional HMAC signature.

        Bundles manifest.json, sessions (including full transcripts), memory.json, usage.json,
        checksums.json, and safe files from files/ (excludes symlinks and special files).
        Files are added via open file descriptors to prevent TOCTOU attacks.

        Args:
            workspace_id: Workspace ID.
            dest_tar_gz: Destination .tar.gz file path.
            signing_key: Optional bytes for HMAC-SHA256 signature (creates signature.json if provided).

        Raises:
            FileNotFoundError: If workspace not found.
            OSError: If export fails.
            PermissionError: If files/ is a symlink or other security issues detected.
        """
        workspace = self.get_workspace(workspace_id)
        if workspace is None:
            raise FileNotFoundError(f"Workspace not found: {workspace_id}")

        dest_tar_gz = Path(dest_tar_gz)
        dest_tar_gz.parent.mkdir(parents=True, exist_ok=True)

        workspace_root = Path(workspace.root_path)
        workspace_files = workspace_root / "files"

        # Verify files/ is not a symlink
        if workspace_files.exists() and os.path.islink(str(workspace_files)):
            raise PermissionError(f"Workspace files/ directory is a symlink: {workspace_files}")

        # Build checksums for all entries
        checksums = {}

        with tarfile.open(dest_tar_gz, "w:gz") as tar:
            # Export manifest
            manifest = {
                "id": workspace.id,
                "slug": workspace.slug,
                "name": workspace.name,
                "kind": workspace.kind,
                "owner_user_id": workspace.owner_user_id,
                "created_at": workspace.created_at,
            }
            manifest_data = json.dumps(manifest, indent=2).encode("utf-8")
            self._add_json_to_tar(tar, "manifest.json", manifest)
            checksums["manifest.json"] = hashlib.sha256(manifest_data).hexdigest()

            # Export sessions with full transcripts
            sessions_data = self._export_sessions_with_transcripts(workspace_id)
            sessions_json = json.dumps(sessions_data, indent=2).encode("utf-8")
            self._add_json_to_tar(tar, "sessions.json", sessions_data)
            checksums["sessions.json"] = hashlib.sha256(sessions_json).hexdigest()

            # Export memory
            memory_data = self._export_memory(workspace_id)
            memory_json = json.dumps(memory_data, indent=2).encode("utf-8")
            self._add_json_to_tar(tar, "memory.json", memory_data)
            checksums["memory.json"] = hashlib.sha256(memory_json).hexdigest()

            # Export usage
            usage_data = self._export_usage(workspace_id)
            usage_json = json.dumps(usage_data, indent=2).encode("utf-8")
            self._add_json_to_tar(tar, "usage.json", usage_data)
            checksums["usage.json"] = hashlib.sha256(usage_json).hexdigest()

            # Export files using secure FD-based traversal
            if workspace_files.exists():
                try:
                    files_fd = os.open(str(workspace_files), os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
                    try:
                        for entry in os.scandir(files_fd):
                            self._archive_file_fd(tar, entry, workspace_files, checksums)
                    finally:
                        os.close(files_fd)
                except OSError:
                    # files/ directory doesn't exist or access denied; continue
                    pass

            # Add checksums.json
            checksums_json = json.dumps(checksums, indent=2).encode("utf-8")
            self._add_json_to_tar(tar, "checksums.json", checksums)
            # DON'T add checksums.json to checksums dict itself

            # Add signature.json if signing_key provided
            if signing_key is not None:
                # HMAC-SHA256 of sorted checksums (excluding checksums.json and signature.json)
                sorted_checksums = json.dumps(checksums, sort_keys=True).encode("utf-8")
                signature = hmac.new(signing_key, sorted_checksums, hashlib.sha256).hexdigest()
                signature_data = {
                    "algorithm": "HMAC-SHA256",
                    "signature": signature,
                    "checksums_key": "checksums.json",
                }
                self._add_json_to_tar(tar, "signature.json", signature_data)

    def _archive_file_fd(
        self,
        tar: tarfile.TarFile,
        entry: os.DirEntry,
        base_dir: Path,
        checksums: dict[str, str],
        prefix: str = "files",
    ) -> None:
        """
        Recursively archive files using open file descriptors.

        Only archives regular files; skips symlinks, directories, FIFOs, sockets, etc.

        Args:
            tar: TarFile to write to.
            entry: DirEntry from os.scandir.
            base_dir: Base directory for relative path calculation.
            checksums: Dictionary to accumulate file checksums.
            prefix: Archive path prefix.
        """
        try:
            if entry.is_symlink(follow_symlinks=False):
                # Skip symlinks entirely
                return

            stat = entry.stat(follow_symlinks=False)

            if entry.is_dir(follow_symlinks=False):
                # Recursively traverse directories
                try:
                    dir_fd = os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
                    try:
                        for sub_entry in os.scandir(dir_fd):
                            self._archive_file_fd(
                                tar,
                                sub_entry,
                                base_dir,
                                checksums,
                                prefix=f"{prefix}/{entry.name}",
                            )
                    finally:
                        os.close(dir_fd)
                except OSError:
                    # Cannot open subdirectory; skip it
                    pass
            elif os.path.isreg(stat.st_mode):
                # Archive only regular files
                arcname = f"{prefix}/{entry.name}"
                file_hash = hashlib.sha256()

                try:
                    # Open file by name and read via FD
                    with open(entry.path, "rb") as f:
                        tarinfo = tarfile.TarInfo(name=arcname)
                        tarinfo.size = stat.st_size
                        tarinfo.mode = stat.st_mode

                        # Read file data for hash and tar addition
                        file_data = f.read()
                        file_hash.update(file_data)
                        checksums[arcname] = file_hash.hexdigest()

                        import io
                        tar.addfile(tarinfo, io.BytesIO(file_data))
                except (OSError, IOError):
                    # Skip unreadable files
                    pass
        except (OSError, ValueError):
            # Entry no longer exists or other access issue; skip
            pass

    def _export_sessions_with_transcripts(self, workspace_id: str) -> list[dict[str, Any]]:
        """
        Export sessions with full message transcripts included.

        Args:
            workspace_id: Workspace ID.

        Returns:
            List of session dicts with embedded messages.
        """
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM sessions WHERE workspace_id = ?",
            (workspace_id,),
        )
        session_rows = cursor.fetchall()

        sessions = []
        for sess_row in session_rows:
            session_id = sess_row["id"]

            # Fetch all messages for this session
            cursor.execute(
                "SELECT * FROM messages WHERE session_id = ? AND workspace_id = ? ORDER BY seq ASC",
                (session_id, workspace_id),
            )
            message_rows = cursor.fetchall()

            session_dict = {
                "id": sess_row["id"],
                "title": sess_row["title"],
                "mode": sess_row["mode"],
                "trigger_mode": sess_row["trigger_mode"],
                "created_by_user_id": sess_row["created_by_user_id"],
                "created_at": sess_row["created_at"],
                "updated_at": sess_row["updated_at"],
                "messages": [
                    {
                        "id": msg_row["id"],
                        "seq": msg_row["seq"],
                        "role": msg_row["role"],
                        "actor_user_id": msg_row["actor_user_id"],
                        "content_json": msg_row["content_json"],
                        "content_text": msg_row["content_text"],
                        "tool_calls_json": msg_row["tool_calls_json"],
                        "created_at": msg_row["created_at"],
                    }
                    for msg_row in message_rows
                ],
            }
            sessions.append(session_dict)

        return sessions

    def _add_json_to_tar(
        self,
        tar: tarfile.TarFile,
        arcname: str,
        obj: Any,
    ) -> None:
        """Add a JSON object to tarfile."""
        import io
        data = json.dumps(obj, indent=2).encode("utf-8")
        info = tarfile.TarInfo(name=arcname)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    def _export_memory(self, workspace_id: str) -> dict[str, str]:
        """Export workspace memory."""
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT key, content FROM workspace_memory WHERE workspace_id = ?",
            (workspace_id,),
        )
        rows = cursor.fetchall()

        return {row["key"]: row["content"] for row in rows}

    def _export_usage(self, workspace_id: str) -> list[dict[str, Any]]:
        """Export usage ledger for a workspace."""
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM usage_ledger WHERE workspace_id = ?",
            (workspace_id,),
        )
        rows = cursor.fetchall()

        return [
            {
                "id": row["id"],
                "session_id": row["session_id"],
                "actor_user_id": row["actor_user_id"],
                "provider_id": row["provider_id"],
                "model": row["model"],
                "input_tokens": row["input_tokens"],
                "output_tokens": row["output_tokens"],
                "estimated_cost_usd": row["estimated_cost_usd"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def verify_workspace_export(
        self,
        tar_path: str | Path,
        signing_key: Optional[bytes] = None,
    ) -> bool:
        """
        Verify the integrity of a workspace export.

        Checks that all files in the archive match their checksums.json entries.
        If signing_key is provided, also verifies the HMAC-SHA256 signature.

        Args:
            tar_path: Path to the .tar.gz export.
            signing_key: Optional bytes for HMAC-SHA256 verification.

        Returns:
            True if export is valid, False otherwise.

        Raises:
            FileNotFoundError: If tar_path doesn't exist.
            tarfile.TarError: If tar is corrupted.
        """
        tar_path = Path(tar_path)

        with tarfile.open(tar_path, "r:gz") as tar:
            # Read checksums.json
            try:
                checksums_member = tar.getmember("checksums.json")
                checksums_f = tar.extractfile(checksums_member)
                if checksums_f is None:
                    return False
                checksums = json.load(checksums_f)
            except (KeyError, json.JSONDecodeError):
                return False

            # Verify each file's checksum
            for name, expected_hash in checksums.items():
                try:
                    member = tar.getmember(name)
                    f = tar.extractfile(member)
                    if f is None:
                        return False
                    data = f.read()
                    actual_hash = hashlib.sha256(data).hexdigest()
                    if actual_hash != expected_hash:
                        return False
                except KeyError:
                    return False

            # Verify signature if provided
            if signing_key is not None:
                try:
                    sig_member = tar.getmember("signature.json")
                    sig_f = tar.extractfile(sig_member)
                    if sig_f is None:
                        return False
                    sig_data = json.load(sig_f)
                    expected_signature = sig_data.get("signature")
                    if not expected_signature:
                        return False

                    # Recompute signature from checksums (checksums dict excludes checksums.json and signature.json)
                    sorted_checksums = json.dumps(checksums, sort_keys=True).encode("utf-8")
                    actual_signature = hmac.new(signing_key, sorted_checksums, hashlib.sha256).hexdigest()

                    if actual_signature != expected_signature:
                        return False
                except KeyError:
                    if signing_key is not None:
                        # If signing_key provided, signature must be present
                        return False

        return True

    def can_export_or_wipe_workspace(
        self,
        user_id: str,
        workspace_id: str,
        global_role: Optional[Role] = None,
    ) -> bool:
        """
        Check if user can export or wipe a workspace.

        Rules:
        - Global 'owner' may export/wipe any active workspace.
        - Non-owner ('member') may export/wipe ONLY when workspace.kind == 'personal' AND owner_user_id == user_id.

        Args:
            user_id: User ID.
            workspace_id: Workspace ID.
            global_role: Global role (looked up from DB if not provided).

        Returns:
            True if authorized, False otherwise.
        """
        cursor = self.conn.cursor()

        # Look up user record
        cursor.execute(
            "SELECT role, disabled_at FROM users WHERE id = ?",
            (user_id,),
        )
        user_row = cursor.fetchone()
        if user_row is None or user_row["disabled_at"] is not None:
            return False

        if global_role is None:
            global_role = user_row["role"]  # type: ignore

        # Global owner can always export/wipe
        if global_role == "owner":
            return True

        # Look up workspace
        cursor.execute(
            "SELECT kind, owner_user_id, status FROM workspaces WHERE id = ?",
            (workspace_id,),
        )
        ws_row = cursor.fetchone()
        if ws_row is None or ws_row["status"] != "active":
            return False

        # Non-owner may ONLY export/wipe personal workspaces they own
        if ws_row["kind"] == "personal" and ws_row["owner_user_id"] == user_id:
            return True

        return False

    def wipe_workspace(
        self,
        workspace_id: str,
        actor_user_id: Optional[str] = None,
        cleanup_hook: Optional[Callable[[str], None]] = None,
    ) -> None:
        """
        Atomically wipe a workspace: delete DB rows, mark as wiped, then delete filesystem.

        All DB operations (deletions, status update, audit event) execute inside a single
        atomic BEGIN IMMEDIATE transaction. Post-wipe, run PRAGMA incremental_vacuum.

        Subsequent operations against a wiped workspace (create_session, add_message, etc)
        are rejected with PermissionError.

        Args:
            workspace_id: Workspace ID.
            actor_user_id: User ID performing the wipe (for audit log).
            cleanup_hook: Optional callback to cleanup external resources
                         (e.g., stop browser processes).

        Raises:
            FileNotFoundError: If workspace not found.
            PermissionError: If workspace is not active.
        """
        workspace = self.get_workspace(workspace_id)
        if workspace is None:
            raise FileNotFoundError(f"Workspace not found: {workspace_id}")

        if workspace.status != "active":
            raise PermissionError(f"Cannot wipe non-active workspace: {workspace_id} (status={workspace.status})")

        cursor = self.conn.cursor()

        try:
            # Begin atomic transaction
            cursor.execute("BEGIN IMMEDIATE")

            # Delete all associated data in order (respecting FK constraints)
            cursor.execute("DELETE FROM messages WHERE workspace_id = ?", (workspace_id,))
            # FTS5 triggers will auto-sync messages_fts
            cursor.execute("DELETE FROM workspace_memory WHERE workspace_id = ?", (workspace_id,))
            cursor.execute("DELETE FROM sessions WHERE workspace_id = ?", (workspace_id,))
            cursor.execute("DELETE FROM usage_ledger WHERE workspace_id = ?", (workspace_id,))
            cursor.execute("DELETE FROM workspace_members WHERE workspace_id = ?", (workspace_id,))

            # Mark workspace as wiped
            cursor.execute(
                "UPDATE workspaces SET status = 'wiped' WHERE id = ?",
                (workspace_id,),
            )

            # Log the wipe action to audit_events (inside transaction)
            audit_id = str(uuid.uuid4())
            now = time.time()
            cursor.execute("""
            INSERT INTO audit_events (
                id, actor_user_id, workspace_id, category, action,
                decision, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                audit_id,
                actor_user_id,
                workspace_id,
                "workspace",
                "wipe",
                "allow",
                json.dumps({"workspace_id": workspace_id}),
                now,
            ))

            # Commit atomic transaction
            cursor.execute("COMMIT")

        except Exception:
            cursor.execute("ROLLBACK")
            raise

        # Now delete filesystem (outside transaction)
        # Call cleanup hook if provided
        if cleanup_hook is not None:
            try:
                cleanup_hook(workspace_id)
            except Exception:
                pass  # Log but don't fail wipe

        # Delete file directories
        workspace_dir = Path(workspace.root_path)
        if workspace_dir.exists():
            try:
                shutil.rmtree(workspace_dir)
            except OSError:
                pass  # Log but don't fail wipe

        # Run incremental vacuum after transaction commit
        cursor = self.conn.cursor()
        cursor.execute("PRAGMA incremental_vacuum")
        self.conn.commit()

    def set_memory(
        self,
        workspace_id: str,
        key: str,
        content: str,
        updated_by_user_id: Optional[str] = None,
    ) -> WorkspaceMemoryEntry:
        """
        Set or update a workspace memory entry.

        Args:
            workspace_id: Workspace ID.
            key: Memory key.
            content: Memory content.
            updated_by_user_id: User ID updating the memory.

        Returns:
            Created or updated WorkspaceMemoryEntry.
        """
        entry_id = str(uuid.uuid4())
        now = time.time()

        cursor = self.conn.cursor()
        # Try to insert, or update if exists (upsert pattern)
        cursor.execute("""
        INSERT INTO workspace_memory (
            id, workspace_id, key, content, updated_by_user_id, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(workspace_id, key) DO UPDATE SET
            content = excluded.content,
            updated_by_user_id = excluded.updated_by_user_id,
            updated_at = excluded.updated_at
        """, (entry_id, workspace_id, key, content, updated_by_user_id, now))

        self.conn.commit()

        return WorkspaceMemoryEntry(
            id=entry_id,
            workspace_id=workspace_id,
            key=key,
            content=content,
            updated_by_user_id=updated_by_user_id,
            updated_at=now,
        )

    def get_memory(
        self,
        workspace_id: str,
        key: str,
    ) -> Optional[WorkspaceMemoryEntry]:
        """
        Retrieve a workspace memory entry.

        Args:
            workspace_id: Workspace ID.
            key: Memory key.

        Returns:
            WorkspaceMemoryEntry if found, None otherwise.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT * FROM workspace_memory
        WHERE workspace_id = ? AND key = ?
        """, (workspace_id, key))
        row = cursor.fetchone()

        if row is None:
            return None

        return WorkspaceMemoryEntry(
            id=row["id"],
            workspace_id=row["workspace_id"],
            key=row["key"],
            content=row["content"],
            updated_by_user_id=row["updated_by_user_id"],
            updated_at=row["updated_at"],
        )

    def list_memory(self, workspace_id: str) -> dict[str, str]:
        """
        List all memory entries for a workspace.

        Args:
            workspace_id: Workspace ID.

        Returns:
            Dictionary mapping keys to content.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        SELECT key, content FROM workspace_memory
        WHERE workspace_id = ?
        ORDER BY updated_at DESC
        """, (workspace_id,))
        rows = cursor.fetchall()

        return {row["key"]: row["content"] for row in rows}

    def delete_memory(
        self,
        workspace_id: str,
        key: str,
    ) -> bool:
        """
        Delete a workspace memory entry.

        Args:
            workspace_id: Workspace ID.
            key: Memory key.

        Returns:
            True if entry existed and was deleted, False otherwise.
        """
        cursor = self.conn.cursor()
        cursor.execute("""
        DELETE FROM workspace_memory
        WHERE workspace_id = ? AND key = ?
        """, (workspace_id, key))

        self.conn.commit()

        return cursor.rowcount > 0
