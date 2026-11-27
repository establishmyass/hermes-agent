# Codex Security Gate Brief — `G-RBAC-1` (WP-07: SQLite Workspaces, RBAC & Usage Repository)

> **Assigned Agent:** **Codex** (Read-Only Adversarial Security Audit)  
> **Target Worktree / Branch:** `/tmp/deify-lanes/import-wp-07` (`deify/wp-07-sqlite-workspaces`)  
> **Reference Contracts:**
> - `docs/deification/02-CONTRACTS.md` (**Contract C**)
> - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-RBAC-1`**)

---

## 1. Review Scope
Adversarially audit `core/storage/` (`schema.py`, `models.py`, `users.py`, `workspaces.py`, `sessions.py`, `usage.py`, `audit.py`) and `tests/deification/test_wp07_sqlite_workspaces.py` for:

1. **RBAC Enforcement & Privilege Escalation:**
   - Can a `viewer` perform any write/manage action even if assigned `editor`/`admin` in `workspace_members`?
   - Can a `member` read or mutate a workspace they do not belong to?
   - Are disabled users (`disabled_at IS NOT NULL`) properly blocked or flagged?
2. **Cross-Workspace Isolation & SQL Injection:**
   - Do ALL queries on `messages`, `workspace_memory`, `sessions`, and `usage_ledger` strictly bind `workspace_id` via parameterized SQL?
   - Does `search_messages()` properly escape SQL `LIKE` wildcards (`%`, `_`) or use safe FTS5 queries without allowing cross-workspace leakage?
3. **Path Containment, Export & Wipe Security:**
   - Can `resolve_workspace_path()` be bypassed via `..`, null bytes, absolute paths, or nested symlinks?
   - Can `export_workspace()` leak files outside `files/` via symlinks, directory symlinks, or tar path traversal?
   - Does `wipe_workspace()` delete files, browser profile dir, `messages`, `messages_fts`, `workspace_memory`, `sessions`, run `PRAGMA incremental_vacuum`, and preserve an immutable `audit_events` row?
4. **Turn Lock Concurrency:**
   - Is `acquire_turn_lock` / `release_turn_lock` race-free (atomic SQLite conditional `UPDATE`) and immune to lock stealing by a wrong `lock_id`?

---

## 2. Verification Command
Run: `./scripts/deify_check.sh`

---

## 3. Required Output Format
Reply using the canonical `Codex Security Gate Sign-Off` block from `docs/deification/04-SECURITY-AUDIT-GATES.md` §2 (`SECURITY-APPROVED` or `CHANGES-REQUIRED` with exact file/line findings).
