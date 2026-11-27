"""Workspace CRUD, RBAC membership, descriptor-anchored file isolation, signed export, and retryable atomic wipe."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import shutil
import sqlite3
import stat
import tarfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Optional

from .models import (
    Role,
    WorkspaceKind,
    WorkspaceMemberRecord,
    WorkspaceMemoryEntry,
    WorkspaceRecord,
    WorkspaceRole,
)

_READ_ACTIONS = frozenset({"read_session", "read_files", "search_memory", "list_members"})
_WRITE_ACTIONS = frozenset({"write_message", "edit_memory", "upload_file"})
_MANAGE_ACTIONS = frozenset({"manage_workspace", "manage_members"})
_EXPORT_WIPE_ACTIONS = frozenset({"export_workspace", "wipe_workspace"})


def _is_safe_archive_member_name(name: str) -> bool:
    if not name or "\x00" in name or "\\" in name or name.startswith("/"):
        return False
    parts = name.split("/")
    return all(part not in ("", ".", "..") for part in parts)


class WorkspaceRepository:
    """Manage workspaces with DB-authoritative RBAC, FD-anchored file safety, signed export, and retryable wipe."""

    def __init__(self, conn: sqlite3.Connection, data_root: Path | str):
        self.conn = conn
        self.data_root = Path(data_root)

    def _get_active_user_role(self, user_id: str) -> Optional[Role]:
        cursor = self.conn.cursor()
        cursor.execute("SELECT role, disabled_at FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        if row is None or row["disabled_at"] is not None:
            return None
        return row["role"]  # type: ignore

    def _require_active_workspace(self, workspace_id: str) -> WorkspaceRecord:
        ws = self.get_workspace(workspace_id)
        if ws is None:
            raise FileNotFoundError(f"Workspace not found: {workspace_id}")
        if ws.status != "active":
            raise PermissionError(f"Workspace {workspace_id} is not active (status={ws.status})")
        return ws

    def create_workspace(
        self,
        slug: str,
        name: str,
        kind: WorkspaceKind,
        owner_user_id: str,
        default_model_group: str = "main",
    ) -> WorkspaceRecord:
        if self._get_active_user_role(owner_user_id) is None:
            raise PermissionError(f"Owner user missing or disabled: {owner_user_id}")

        workspace_id = str(uuid.uuid4())
        created_at = time.time()

        workspace_dir = self.data_root / "workspaces" / workspace_id
        files_dir = workspace_dir / "files"
        browser_dir = workspace_dir / "browser"

        workspace_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        files_dir.mkdir(mode=0o700, exist_ok=False)
        browser_dir.mkdir(mode=0o700, exist_ok=False)

        root_path = str(workspace_dir)
        browser_profile_path = str(browser_dir)
        memory_namespace = f"ws_{workspace_id}"

        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO workspaces (
                id, slug, name, kind, owner_user_id, root_path,
                browser_profile_path, memory_namespace, default_model_group, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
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
            ),
        )
        cursor.execute(
            """
            INSERT INTO workspace_members (workspace_id, user_id, workspace_role, added_at)
            VALUES (?, ?, ?, ?)
            """,
            (workspace_id, owner_user_id, "admin", created_at),
        )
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
        role = self._get_active_user_role(user_id)
        if role is None:
            return []

        cursor = self.conn.cursor()
        cursor.execute(
            """
            SELECT DISTINCT w.* FROM workspaces w
            INNER JOIN workspace_members wm ON w.id = wm.workspace_id
            WHERE wm.user_id = ? AND w.status = 'active'
            ORDER BY w.created_at DESC
            """,
            (user_id,),
        )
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
        self._require_active_workspace(workspace_id)
        if self._get_active_user_role(user_id) is None:
            raise PermissionError(f"User missing or disabled: {user_id}")

        added_at = time.time()
        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO workspace_members (workspace_id, user_id, workspace_role, added_at)
            VALUES (?, ?, ?, ?)
            """,
            (workspace_id, user_id, workspace_role, added_at),
        )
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
        cursor = self.conn.cursor()
        cursor.execute(
            """
            SELECT workspace_role FROM workspace_members
            WHERE workspace_id = ? AND user_id = ?
            """,
            (workspace_id, user_id),
        )
        row = cursor.fetchone()
        return row["workspace_role"] if row is not None else None  # type: ignore

    def can_export_or_wipe_workspace(
        self,
        user_id: str,
        workspace_id: str,
        global_role: Optional[Role] = None,  # Deprecated/ignored: DB role is authoritative
        *,
        allow_wiping_status: bool = False,
    ) -> bool:
        del global_role  # Always authoritative from DB
        db_role = self._get_active_user_role(user_id)
        if db_role is None:
            return False

        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT kind, owner_user_id, status FROM workspaces WHERE id = ?",
            (workspace_id,),
        )
        ws_row = cursor.fetchone()
        if ws_row is None:
            return False
        allowed_statuses = ("active", "wiping") if allow_wiping_status else ("active",)
        if ws_row["status"] not in allowed_statuses:
            return False

        if db_role == "owner":
            return True
        if db_role == "viewer":
            return False
        # Member may export/wipe ONLY their own personal workspace
        return ws_row["kind"] == "personal" and ws_row["owner_user_id"] == user_id

    def authorize_workspace_action(
        self,
        user_id: str,
        global_role: Optional[Role] = None,  # Deprecated/ignored: DB role is authoritative
        workspace_id: str = "",
        action: str = "",
    ) -> bool:
        del global_role  # Always authoritative from DB
        db_role = self._get_active_user_role(user_id)
        if db_role is None:
            return False

        cursor = self.conn.cursor()
        cursor.execute("SELECT status FROM workspaces WHERE id = ?", (workspace_id,))
        ws_row = cursor.fetchone()
        if ws_row is None or ws_row["status"] != "active":
            return False

        if db_role == "owner":
            return True

        # Export & wipe always use the single canonical ownership rule
        if action in _EXPORT_WIPE_ACTIONS:
            return self.can_export_or_wipe_workspace(user_id, workspace_id)

        # All non-owners MUST hold workspace membership before any read/write/manage grant
        ws_role = self.get_workspace_role(workspace_id, user_id)
        if ws_role is None:
            return False

        # Global viewers are strictly read-only on workspaces they belong to
        if db_role == "viewer":
            return action in _READ_ACTIONS

        if action in _READ_ACTIONS:
            return True
        if action in _WRITE_ACTIONS:
            return ws_role in ("editor", "admin")
        if action in _MANAGE_ACTIONS:
            return ws_role == "admin"
        return False

    def _open_trusted_files_dir_fd(self, workspace: WorkspaceRecord) -> int:
        """Open workspace/files anchored via O_NOFOLLOW directory descriptors."""
        root_fd = os.open(workspace.root_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            files_fd = os.open("files", os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=root_fd)
            return files_fd
        finally:
            os.close(root_fd)

    def open_workspace_file_fd(
        self,
        workspace: WorkspaceRecord,
        rel_path: str,
        *,
        flags: int = os.O_RDONLY,
    ) -> int:
        """Open a regular file strictly inside workspace/files using O_NOFOLLOW segment walking."""
        fresh = self._require_active_workspace(workspace.id)
        if not rel_path or "\x00" in rel_path or rel_path.startswith("/"):
            raise PermissionError("Invalid relative workspace path")
        parts = [p for p in Path(rel_path).parts]
        if not parts or any(p in ("", ".", "..", "/") for p in parts):
            raise PermissionError(f"Path traversal rejected: {rel_path}")

        cur_fd = self._open_trusted_files_dir_fd(fresh)
        try:
            for part in parts[:-1]:
                next_fd = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = next_fd
            file_fd = os.open(parts[-1], flags | os.O_NOFOLLOW, dir_fd=cur_fd)
            try:
                st = os.fstat(file_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError(f"Non-regular file rejected: {rel_path}")
                return file_fd
            except Exception:
                os.close(file_fd)
                raise
        finally:
            os.close(cur_fd)

    def resolve_workspace_path(
        self,
        workspace: WorkspaceRecord,
        rel_path: str,
    ) -> Path:
        """Validate and resolve a path strictly inside an active, non-symlink workspace/files root."""
        if "\x00" in rel_path:
            raise ValueError("Path contains NUL byte")
        fresh = self._require_active_workspace(workspace.id)
        if rel_path.startswith("/"):
            raise PermissionError(f"Absolute path rejected: {rel_path}")

        # Verify workspace root and files/ are real non-symlink directories via O_NOFOLLOW
        try:
            files_fd = self._open_trusted_files_dir_fd(fresh)
            os.close(files_fd)
        except OSError as exc:
            raise PermissionError(f"Untrusted symlink or missing workspace files root: {exc}") from exc

        workspace_files = Path(fresh.root_path) / "files"
        raw_parts = Path(rel_path).parts
        if any(p == ".." for p in raw_parts):
            raise PermissionError(f"Path traversal rejected: {rel_path}")

        # Walk existing prefix components with lstat to reject any intermediate symlink
        probe = workspace_files
        for part in raw_parts:
            if part in ("", "."):
                continue
            probe = probe / part
            try:
                st = os.lstat(probe)
            except FileNotFoundError:
                break
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError(f"Symlink component rejected: {probe}")

        files_resolved = workspace_files.resolve()
        full_path = (workspace_files / rel_path).resolve()
        try:
            full_path.relative_to(files_resolved)
        except ValueError as exc:
            raise PermissionError(f"Path escapes workspace: {rel_path}") from exc

        return full_path

    def export_workspace(
        self,
        workspace_id: str,
        dest_tar_gz: str | Path,
        signing_key: bytes,
        *,
        actor_user_id: Optional[str] = None,
    ) -> None:
        """Export an active workspace into an integrity-checked, HMAC-signed .tar.gz archive."""
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
            raise ValueError("Non-empty signing_key is required for workspace export")

        if actor_user_id is not None and not self.can_export_or_wipe_workspace(actor_user_id, workspace_id):
            raise PermissionError(f"User {actor_user_id} is not authorized to export workspace {workspace_id}")

        workspace = self._require_active_workspace(workspace_id)
        dest_tar_gz = Path(dest_tar_gz)
        dest_tar_gz.parent.mkdir(parents=True, exist_ok=True)

        # Anchor files/ via O_NOFOLLOW before archiving (fails closed if files/ is a symlink)
        files_fd: Optional[int] = None
        workspace_files = Path(workspace.root_path) / "files"
        if os.path.lexists(workspace_files):
            try:
                files_fd = self._open_trusted_files_dir_fd(workspace)
            except OSError as exc:
                raise PermissionError(f"Workspace files/ root is untrusted: {exc}") from exc

        checksums: dict[str, str] = {}
        try:
            with tarfile.open(dest_tar_gz, "w:gz") as tar:
                manifest = {
                    "id": workspace.id,
                    "slug": workspace.slug,
                    "name": workspace.name,
                    "kind": workspace.kind,
                    "owner_user_id": workspace.owner_user_id,
                    "created_at": workspace.created_at,
                }
                self._add_json_and_hash(tar, "manifest.json", manifest, checksums)
                self._add_json_and_hash(
                    tar,
                    "sessions.json",
                    self._export_sessions_with_transcripts(workspace_id),
                    checksums,
                )
                self._add_json_and_hash(tar, "memory.json", self._export_memory(workspace_id), checksums)
                self._add_json_and_hash(tar, "usage.json", self._export_usage(workspace_id), checksums)

                if files_fd is not None:
                    self._archive_dir_fd(tar, files_fd, "files", checksums)

                # Write checksums.json and HMAC-SHA256 signature.json over sorted checksums
                self._add_json_to_tar(tar, "checksums.json", checksums)
                canonical_checksums = json.dumps(checksums, sort_keys=True, separators=(",", ":")).encode("utf-8")
                sig_hex = hmac.new(bytes(signing_key), canonical_checksums, hashlib.sha256).hexdigest()
                signature_data = {
                    "algorithm": "HMAC-SHA256",
                    "signature": sig_hex,
                    "checksums_key": "checksums.json",
                }
                self._add_json_to_tar(tar, "signature.json", signature_data)
        finally:
            if files_fd is not None:
                os.close(files_fd)

    def _archive_dir_fd(
        self,
        tar: tarfile.TarFile,
        dir_fd: int,
        prefix: str,
        checksums: dict[str, str],
    ) -> None:
        """Traverse directory anchored to dir_fd using O_NOFOLLOW; archive verified regular files only."""
        for name in sorted(os.listdir(dir_fd)):
            if name in (".", "..") or "/" in name or "\x00" in name:
                continue
            try:
                lst = os.lstat(name, dir_fd=dir_fd)
            except OSError:
                continue
            if stat.S_ISLNK(lst.st_mode):
                continue

            arcname = f"{prefix}/{name}"
            if stat.S_ISDIR(lst.st_mode):
                try:
                    sub_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=dir_fd)
                except OSError:
                    continue
                try:
                    self._archive_dir_fd(tar, sub_fd, arcname, checksums)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(lst.st_mode):
                try:
                    file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
                except OSError:
                    continue
                try:
                    fst = os.fstat(file_fd)
                    if not stat.S_ISREG(fst.st_mode):
                        os.close(file_fd)
                        continue
                    with os.fdopen(file_fd, "rb") as fobj:
                        file_data = fobj.read()
                except OSError:
                    try:
                        os.close(file_fd)
                    except OSError:
                        pass
                    continue
                tarinfo = tarfile.TarInfo(name=arcname)
                tarinfo.size = len(file_data)
                tarinfo.mode = stat.S_IMODE(fst.st_mode)
                tar.addfile(tarinfo, io.BytesIO(file_data))
                checksums[arcname] = hashlib.sha256(file_data).hexdigest()

    def _add_json_and_hash(
        self,
        tar: tarfile.TarFile,
        arcname: str,
        obj: Any,
        checksums: dict[str, str],
    ) -> None:
        data = json.dumps(obj, indent=2, sort_keys=True).encode("utf-8")
        info = tarfile.TarInfo(name=arcname)
        info.size = len(data)
        info.mode = 0o600
        tar.addfile(info, io.BytesIO(data))
        checksums[arcname] = hashlib.sha256(data).hexdigest()

    def _add_json_to_tar(self, tar: tarfile.TarFile, arcname: str, obj: Any) -> None:
        data = json.dumps(obj, indent=2, sort_keys=True).encode("utf-8")
        info = tarfile.TarInfo(name=arcname)
        info.size = len(data)
        info.mode = 0o600
        tar.addfile(info, io.BytesIO(data))

    def _export_sessions_with_transcripts(self, workspace_id: str) -> list[dict[str, Any]]:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM sessions WHERE workspace_id = ? ORDER BY created_at ASC", (workspace_id,))
        session_rows = cursor.fetchall()
        sessions = []
        for sess_row in session_rows:
            cursor.execute(
                "SELECT * FROM messages WHERE session_id = ? AND workspace_id = ? ORDER BY seq ASC",
                (sess_row["id"], workspace_id),
            )
            message_rows = cursor.fetchall()
            sessions.append(
                {
                    "id": sess_row["id"],
                    "title": sess_row["title"],
                    "mode": sess_row["mode"],
                    "trigger_mode": sess_row["trigger_mode"],
                    "created_by_user_id": sess_row["created_by_user_id"],
                    "created_at": sess_row["created_at"],
                    "updated_at": sess_row["updated_at"],
                    "messages": [
                        {
                            "id": m["id"],
                            "seq": m["seq"],
                            "role": m["role"],
                            "actor_user_id": m["actor_user_id"],
                            "content_json": m["content_json"],
                            "content_text": m["content_text"],
                            "tool_calls_json": m["tool_calls_json"],
                            "created_at": m["created_at"],
                        }
                        for m in message_rows
                    ],
                }
            )
        return sessions

    def _export_memory(self, workspace_id: str) -> dict[str, str]:
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT key, content FROM workspace_memory WHERE workspace_id = ? ORDER BY key ASC",
            (workspace_id,),
        )
        return {row["key"]: row["content"] for row in cursor.fetchall()}

    def _export_usage(self, workspace_id: str) -> list[dict[str, Any]]:
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM usage_ledger WHERE workspace_id = ? ORDER BY created_at ASC",
            (workspace_id,),
        )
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
            for row in cursor.fetchall()
        ]

    def verify_workspace_export(
        self,
        tar_path: str | Path,
        signing_key: bytes,
    ) -> bool:
        """Verify complete archive inventory, safe regular-file members, SHA-256 digests, and HMAC signature."""
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
            return False

        tar_path = Path(tar_path)
        with tarfile.open(tar_path, "r:gz") as tar:
            members = tar.getmembers()
            seen_names: set[str] = set()
            member_map: dict[str, tarfile.TarInfo] = {}

            for member in members:
                if not member.isreg():
                    return False
                if not _is_safe_archive_member_name(member.name):
                    return False
                if member.name in seen_names:
                    return False
                seen_names.add(member.name)
                member_map[member.name] = member

            if "checksums.json" not in member_map or "signature.json" not in member_map:
                return False

            try:
                cs_f = tar.extractfile(member_map["checksums.json"])
                sig_f = tar.extractfile(member_map["signature.json"])
                if cs_f is None or sig_f is None:
                    return False
                checksums = json.load(cs_f)
                sig_data = json.load(sig_f)
            except (json.JSONDecodeError, OSError):
                return False

            if not isinstance(checksums, dict) or not isinstance(sig_data, dict):
                return False

            # Every archive member MUST be accounted for — zero unauthenticated extra files
            expected_names = set(checksums.keys()) | {"checksums.json", "signature.json"}
            if seen_names != expected_names:
                return False
            for required_meta in ("manifest.json", "sessions.json", "memory.json", "usage.json"):
                if required_meta not in checksums:
                    return False

            # Verify signature first using constant-time compare
            expected_sig = sig_data.get("signature")
            if not isinstance(expected_sig, str) or sig_data.get("algorithm") != "HMAC-SHA256":
                return False
            canonical_checksums = json.dumps(checksums, sort_keys=True, separators=(",", ":")).encode("utf-8")
            actual_sig = hmac.new(bytes(signing_key), canonical_checksums, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(actual_sig, expected_sig):
                return False

            # Verify every listed file's SHA-256
            for name, expected_hash in checksums.items():
                if not isinstance(expected_hash, str):
                    return False
                fobj = tar.extractfile(member_map[name])
                if fobj is None:
                    return False
                actual_hash = hashlib.sha256(fobj.read()).hexdigest()
                if not hmac.compare_digest(actual_hash, expected_hash):
                    return False

        return True

    def wipe_workspace(
        self,
        workspace_id: str,
        actor_user_id: Optional[str] = None,
        cleanup_hook: Optional[Callable[[str], None]] = None,
    ) -> None:
        """Retryable, fail-closed workspace wipe: active -> wiping -> cleanup -> DB purge + audit -> wiped."""
        if actor_user_id is not None and not self.can_export_or_wipe_workspace(
            actor_user_id, workspace_id, allow_wiping_status=True
        ):
            raise PermissionError(f"User {actor_user_id} is not authorized to wipe workspace {workspace_id}")

        workspace = self.get_workspace(workspace_id)
        if workspace is None:
            raise FileNotFoundError(f"Workspace not found: {workspace_id}")
        if workspace.status not in ("active", "wiping"):
            raise PermissionError(f"Cannot wipe workspace {workspace_id} in status={workspace.status}")

        # Phase 1: Atomically transition active -> wiping so all new writes fail immediately
        cursor = self.conn.cursor()
        try:
            cursor.execute("BEGIN IMMEDIATE")
            cursor.execute("SELECT status FROM workspaces WHERE id = ?", (workspace_id,))
            row = cursor.fetchone()
            if row is None:
                cursor.execute("ROLLBACK")
                raise FileNotFoundError(f"Workspace not found: {workspace_id}")
            if row["status"] not in ("active", "wiping"):
                cursor.execute("ROLLBACK")
                raise PermissionError(f"Cannot wipe workspace {workspace_id} in status={row['status']}")
            if row["status"] == "active":
                cursor.execute("UPDATE workspaces SET status = 'wiping' WHERE id = ?", (workspace_id,))
            cursor.execute("COMMIT")
        except Exception:
            try:
                cursor.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

        # Phase 2: External resource & filesystem cleanup (errors propagate; workspace stays 'wiping' for safe retry)
        if cleanup_hook is not None:
            cleanup_hook(workspace_id)

        workspace_dir = Path(workspace.root_path)
        if os.path.lexists(workspace_dir):
            if os.path.islink(workspace_dir):
                os.unlink(workspace_dir)
            else:
                shutil.rmtree(workspace_dir)

        # Phase 3: Atomically purge DB rows (firing FTS5 delete triggers), mark wiped, and record attributed audit
        try:
            cursor.execute("BEGIN IMMEDIATE")
            cursor.execute("DELETE FROM messages WHERE workspace_id = ?", (workspace_id,))
            cursor.execute("DELETE FROM workspace_memory WHERE workspace_id = ?", (workspace_id,))
            cursor.execute("DELETE FROM sessions WHERE workspace_id = ?", (workspace_id,))
            cursor.execute("DELETE FROM usage_ledger WHERE workspace_id = ?", (workspace_id,))
            cursor.execute("DELETE FROM workspace_members WHERE workspace_id = ?", (workspace_id,))
            cursor.execute("UPDATE workspaces SET status = 'wiped' WHERE id = ?", (workspace_id,))

            audit_id = str(uuid.uuid4())
            now = time.time()
            cursor.execute(
                """
                INSERT INTO audit_events (
                    id, actor_user_id, workspace_id, category, action,
                    target, decision, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    actor_user_id,
                    workspace_id,
                    "workspace",
                    "wipe",
                    workspace_id,
                    "allow",
                    json.dumps({"workspace_id": workspace_id}),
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

        # Phase 4: Reclaim freed SQLite pages
        cursor.execute("PRAGMA incremental_vacuum")
        self.conn.commit()

    def set_memory(
        self,
        workspace_id: str,
        key: str,
        content: str,
        updated_by_user_id: Optional[str] = None,
    ) -> WorkspaceMemoryEntry:
        self._require_active_workspace(workspace_id)
        if updated_by_user_id is not None and not self.authorize_workspace_action(
            updated_by_user_id, workspace_id=workspace_id, action="edit_memory"
        ):
            raise PermissionError(f"User {updated_by_user_id} cannot edit memory in workspace {workspace_id}")

        entry_id = str(uuid.uuid4())
        now = time.time()
        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT INTO workspace_memory (
                id, workspace_id, key, content, updated_by_user_id, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(workspace_id, key) DO UPDATE SET
                content = excluded.content,
                updated_by_user_id = excluded.updated_by_user_id,
                updated_at = excluded.updated_at
            """,
            (entry_id, workspace_id, key, content, updated_by_user_id, now),
        )
        self.conn.commit()
        return WorkspaceMemoryEntry(
            id=entry_id,
            workspace_id=workspace_id,
            key=key,
            content=content,
            updated_by_user_id=updated_by_user_id,
            updated_at=now,
        )

    def get_memory(self, workspace_id: str, key: str) -> Optional[WorkspaceMemoryEntry]:
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM workspace_memory WHERE workspace_id = ? AND key = ?",
            (workspace_id, key),
        )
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
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT key, content FROM workspace_memory WHERE workspace_id = ? ORDER BY updated_at DESC",
            (workspace_id,),
        )
        return {row["key"]: row["content"] for row in cursor.fetchall()}

    def delete_memory(self, workspace_id: str, key: str) -> bool:
        self._require_active_workspace(workspace_id)
        cursor = self.conn.cursor()
        cursor.execute(
            "DELETE FROM workspace_memory WHERE workspace_id = ? AND key = ?",
            (workspace_id, key),
        )
        self.conn.commit()
        return cursor.rowcount > 0
