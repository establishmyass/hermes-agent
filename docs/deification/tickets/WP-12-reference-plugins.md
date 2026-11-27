# WP-12 — Reference Optional Plugins (MCP Client, Remote-SSH, Telegram Channel)

> **Pipeline Assignment:** **Codex** (Primary Workhorse) · **Gate:** Antigravity Integration + Manifest Review

---

## 1. Objective
Prove every seam of the unified `apply(ctx)` Plugin SDK (`WP-09`/`WP-10`) by migrating two retained upstream capabilities (`tools/mcp_*.py` and `tools/environments/ssh.py`) out of core into standalone optional `tier: isolated` plugins and shipping one clean optional chat-channel plugin (`plugins/channel-telegram`).

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main` (after `WP-10` merges)
- **Working branch:** `deify/wp-12-reference-plugins`
- **Files Allowed:**
  - `plugins/mcp-client/` (`plugin.yaml`, `plugin.py`, `README.md`) — migrated from `tools/mcp_*.py`, then remove `tools/mcp_*.py` from core!
  - `plugins/remote-ssh/` (`plugin.yaml`, `plugin.py`, `README.md`) — migrated from `tools/environments/ssh.py` for managing *remote* external servers (separate from local VPS Host Broker), then remove `tools/environments/ssh.py` from core!
  - `plugins/channel-telegram/` (`plugin.yaml`, `plugin.py`, `README.md`) — minimal webhook/polling Telegram channel adapter registering a declarative config UI slot + message bridge hooks!
  - `tests/deification/test_wp12_reference_plugins.py`

---

## 3. Concrete Requirements
1. All 3 plugins declare `tier: "isolated"` with minimal, explicit `permissions` in `plugin.yaml` (zero wildcards where narrower scopes fit, declarative UI settings schemas).
2. All 3 load cleanly via `PluginHost` (`WP-10`), register their tools/providers/hooks/UI slots via `apply(ctx)`, and cleanly `dispose()` on unmount/reload with zero leaked state or background threads.
3. Core retains ZERO hard imports of `tools.mcp_*` or `tools.environments.ssh` after extraction (`tools/terminal_tool_backends.py` keeps only `local` in core; `remote-ssh` registers its backend cleanly via `ctx.register_provider("terminal_env", "ssh", ...)`).
4. `tests/deification/test_wp12_reference_plugins.py` verifies install, mount, mock tool/channel dispatch, hot-reload, and clean disposal for all 3 plugins, and `scripts/deify_check.sh` passes completely.
