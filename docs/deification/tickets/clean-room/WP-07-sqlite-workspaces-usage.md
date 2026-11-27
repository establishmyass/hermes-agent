# WP-07 — SQLite Multi-User RBAC, Project Workspaces & Usage Metering Repository

> **Work Type:** Pure Python SQLite WAL Storage Layer (Self-Contained Specification)  
> **Scope:** Build a clean, single-database SQLite WAL repository package (`core/storage/`) supporting users & roles, isolated Project/Engagement Workspaces, serialized multi-user chat sessions, per-user/workspace usage & cost ledgers, audit logs, workspace `.tar.gz` export, and atomic secure wipe—tested strictly on temporary synthetic SQLite databases.

---

## 1. Branch & Scope
- **Base branch:** `deify/main` (can run in parallel with `WP-01`/`WP-02`!)
- **Working branch:** `deify/wp-07-sqlite-workspaces`
- **Allowed to create / modify:**
  - `core/storage/__init__.py`
  - `core/storage/schema.py` (SQLite WAL connection bootstrap, `PRAGMA foreign_keys=ON`, `PRAGMA journal_mode=WAL`, `PRAGMA auto_vacuum=INCREMENTAL`, idempotent schema migrations + FTS5 index)
  - `core/storage/models.py` (frozen dataclasses / Literals: `Role`, `WorkspaceKind`, `WorkspaceRole`, `UserRecord`, `WorkspaceRecord`, `SessionRecord`, `MessageRecord`, `UsageEntry`, `AuditEventRecord`)
  - `core/storage/users.py` (user CRUD, role checks, monthly token/USD budget records)
  - `core/storage/workspaces.py` (workspace CRUD, membership RBAC, canonicalized `files/` + `browser/` directory provisioning, workspace-scoped memory & FTS5 search, `.tar.gz` export, atomic wipe + `PRAGMA incremental_vacuum`)
  - `core/storage/sessions.py` (solo & team-room sessions, `trigger_mode` `always|mention`, per-session serialized turn lock preventing concurrent mid-turn interleaving, ordered `seq` message writes with `actor_user_id`)
  - `core/storage/usage.py` (per-call usage ledger aligned with `persistence/conversation/usage.py` token counters + aggregated summary queries grouped by `user`, `workspace`, `session`, or `model` + budget check helper)
  - `core/storage/audit.py` (append-only `audit_events` repository + filtered query)
  - `tests/deification/test_wp07_sqlite_workspaces.py`
- **Out-of-Scope Paths (DO NOT MODIFY):**
  - `docs/`, `broker/`, `frontend/`, `deploy/`

---

## 2. Concrete Schema & Behavioral Requirements

### 2.1 Required Tables (`core/storage/schema.py`)
1. `users`:
   - `id TEXT PRIMARY KEY`, `username TEXT UNIQUE NOT NULL`, `display_name TEXT NOT NULL`, `role TEXT NOT NULL CHECK (role IN ('owner','member','viewer'))`, `auth_credentials_json TEXT NOT NULL DEFAULT '{}'`, `totp_secret_enc TEXT`, `token_budget_monthly INTEGER`, `usd_budget_monthly REAL`, `disabled_at REAL`, `created_at REAL NOT NULL`
2. `workspaces`:
   - `id TEXT PRIMARY KEY`, `slug TEXT UNIQUE NOT NULL`, `name TEXT NOT NULL`, `kind TEXT NOT NULL CHECK (kind IN ('personal','team','engagement'))`, `owner_user_id TEXT NOT NULL REFERENCES users(id)`, `root_path TEXT NOT NULL`, `browser_profile_path TEXT NOT NULL`, `memory_namespace TEXT NOT NULL`, `default_model_group TEXT NOT NULL DEFAULT 'main'`, `status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived','wiped'))`, `created_at REAL NOT NULL`
3. `workspace_members`:
   - `workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE`, `user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE`, `workspace_role TEXT NOT NULL CHECK (workspace_role IN ('admin','editor','viewer'))`, `added_at REAL NOT NULL`, `PRIMARY KEY (workspace_id, user_id)`
4. `sessions`:
   - `id TEXT PRIMARY KEY`, `workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE`, `title TEXT NOT NULL`, `mode TEXT NOT NULL CHECK (mode IN ('solo','team_room'))`, `trigger_mode TEXT NOT NULL CHECK (trigger_mode IN ('always','mention'))`, `created_by_user_id TEXT NOT NULL REFERENCES users(id)`, `active_turn_lock_id TEXT`, `created_at REAL NOT NULL`, `updated_at REAL NOT NULL`
5. `messages` + `messages_fts` (FTS5 virtual table indexed on `content_text` + `workspace_id` + `session_id`):
   - `id TEXT PRIMARY KEY`, `session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE`, `workspace_id TEXT NOT NULL`, `seq INTEGER NOT NULL`, `role TEXT NOT NULL`, `actor_user_id TEXT`, `content_json TEXT NOT NULL`, `content_text TEXT NOT NULL DEFAULT ''`, `tool_calls_json TEXT`, `created_at REAL NOT NULL`, `UNIQUE (session_id, seq)`
6. `workspace_memory`:
   - `id TEXT PRIMARY KEY`, `workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE`, `key TEXT NOT NULL`, `content TEXT NOT NULL`, `updated_by_user_id TEXT`, `updated_at REAL NOT NULL`, `UNIQUE (workspace_id, key)`
7. `usage_ledger`:
   - `id TEXT PRIMARY KEY`, `session_id TEXT`, `workspace_id TEXT NOT NULL`, `actor_user_id TEXT`, `provider_id TEXT NOT NULL`, `model TEXT NOT NULL`, `wire_style TEXT NOT NULL`, `task TEXT NOT NULL DEFAULT 'main'`, `input_tokens INTEGER NOT NULL DEFAULT 0`, `output_tokens INTEGER NOT NULL DEFAULT 0`, `cache_read_tokens INTEGER NOT NULL DEFAULT 0`, `cache_write_tokens INTEGER NOT NULL DEFAULT 0`, `reasoning_tokens INTEGER NOT NULL DEFAULT 0`, `estimated_cost_usd REAL NOT NULL DEFAULT 0.0`, `created_at REAL NOT NULL`
8. `audit_events`:
   - `id TEXT PRIMARY KEY`, `actor_user_id TEXT`, `workspace_id TEXT`, `category TEXT NOT NULL`, `action TEXT NOT NULL`, `target TEXT`, `decision TEXT NOT NULL`, `metadata_json TEXT NOT NULL DEFAULT '{}'`, `created_at REAL NOT NULL`

### 2.2 Workspace Isolation, Concurrency & Lifecycle
- **Directory Layout:** Given `data_root`, creating workspace `ws_id` provisions `<data_root>/workspaces/<ws_id>/files` and `<data_root>/workspaces/<ws_id>/browser` (mode `0700`). Provide `resolve_workspace_path(workspace, rel_path)` that canonicalizes via `realpath` and raises `PermissionError` on any escape outside `files/`.
- **RBAC Helper (`authorize_workspace_action`):** Enforces both global role (`owner`/`member`/`viewer`) and `workspace_members` role (`admin`/`editor`/`viewer`):
  - `viewer` can ONLY read (`read_session`, `read_files`, `search_memory`).
  - `member` can write only inside workspaces where they are `admin` or `editor`.
  - Global `owner` has full admin access across workspaces.
- **Serialized Turn Lock:** `acquire_turn_lock(session_id, lock_id)` / `release_turn_lock(session_id, lock_id)` uses atomic SQLite `UPDATE ... WHERE active_turn_lock_id IS NULL` so concurrent messages in a shared `team_room` serialize cleanly without race conditions.
- **Memory & FTS5 Isolation:** Every search query MUST include `WHERE workspace_id = ?`; zero cross-workspace leakage.
- **Export & Wipe:**
  - `export_workspace(workspace_id, dest_tar_gz)`: bundles `manifest.json`, `sessions.json`, `memory.json`, `usage.json`, and safe regular files under `files/` (rejects symlinks pointing outside `files/`).
  - `wipe_workspace(workspace_id, *, cleanup_hook=None)`: invokes optional `cleanup_hook(workspace_id)` (for stopping live processes/browsers), deletes `files/` and `browser/` trees, deletes workspace messages/FTS rows/memory/sessions, marks workspace `status = 'wiped'`, runs `PRAGMA incremental_vacuum`, and records an `audit_events` row.

---

## 3. Required Tests & Verification
Create `tests/deification/test_wp07_sqlite_workspaces.py` using `tempfile.TemporaryDirectory()`:
1. RBAC matrix test (`owner`, `member`, `viewer`) across private & shared workspaces.
2. Cross-workspace isolation test: memory entries and FTS5 search in Workspace A return zero hits from Workspace B.
3. Path traversal & symlink escape test on `resolve_workspace_path()`.
4. Concurrent serialized turn lock test (second `acquire_turn_lock` fails cleanly while first holds lock; succeeds after release).
5. Usage metering & budget check test: sums by `user`, `workspace`, `session`, and `model` accurately; detects when monthly USD or token cap is exceeded.
6. Export & Wipe test: exported `.tar.gz` contains workspace artifacts and excludes escaping symlinks; after `wipe_workspace()`, files, browser dir, messages, memory, and FTS5 hits are all gone and an audit event is logged.
7. `scripts/deify_check.sh` passes completely.
