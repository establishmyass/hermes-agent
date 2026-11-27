# WP-10 — Hardened Out-of-Process `PluginHost` & Thin Legacy Adapter (`core/kernel/`)

> **Pipeline Assignment:** **Codex** (Primary Workhorse) · **Gate:** Fresh Read-Only **Codex `G-PLG-1`** + Antigravity Integration

---

## 1. Objective
Evolve Hermes's existing out-of-process plugin host (`hermes_cli/plugin_host.py`, `plugin_host_child.py`, `plugin_host_wire.py`) into the hardened **`tier: isolated`** execution tier of our unified Cordis `apply(ctx)` kernel (`core/kernel/`), enforce parent-side capability checks from `plugin.yaml`, ship a thin legacy Hermes plugin adapter strictly isolated in `tier: isolated`, and delete Hermes's 6 fragmented legacy plugin loaders.

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main` (after `WP-09` & `WP-03` merge)
- **Working branch:** `deify/wp-10-isolated-plugin-host`
- **Canonical Contracts:** `docs/deification/02-CONTRACTS.md` (**Contract B.2–B.4**), `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-PLG-1`**)
- **Files Allowed:**
  - `core/kernel/host.py`, `core/kernel/host_child.py`, `core/kernel/host_wire.py` (evolved from `hermes_cli/plugin_host*.py`)
  - `core/kernel/legacy_adapter.py` (thin wrapper adapting legacy `register(ctx)` Hermes tool/provider plugins strictly inside `tier: isolated`)
  - `core/kernel/loader.py` (unified directory & repo plugin manager replacing Hermes's fragmented loaders)
  - Remove obsolete fragmented loaders in `hermes_cli/plugins*.py` and `plugins/plugin_loader.py` once replaced
  - `tests/deification/test_wp10_plugin_host.py`

---

## 3. Concrete Security & Engineering Requirements
1. **Forced Isolation Tier:** All non-builtin plugins (including legacy-adapted plugins) are unconditionally forced into `tier: isolated`; any external manifest declaring `tier: kernel` fails closed with `PermissionError`.
2. **Scrubbed Child Environment:** `PluginHost` spawns child processes with an allowlisted minimal environment (`PATH`, `PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE`) + ONLY the exact secret names explicitly listed in the approved `manifest.permissions.secrets` (NEVER inherits LLM keys, DB encryption keys, auth secrets, or broker tokens).
3. **Parent-Side Capability Enforcement (Never Trust Child):**
   - Every RPC call from child → parent (`register_route`, `register_ui_slot`, `read_workspace_file`, `vps_broker_call`) is re-validated on the **parent side** against `manifest.permissions` (`routes`, `ui_widget`, `workspace_fs`, `external_control`); undeclared calls fail closed with `PermissionError` and emit an audit event.
   - Plugins NEVER get raw Tier 2 bypass on the VPS Host Broker (`external_control` max is `tier1`, and only when Owner explicitly granted it at install).
4. **Crash Containment & Load-Generation Guards:**
   - Killing/crashing a plugin host (`SIGKILL`, infinite loop timeout, OOM) returns clean `PluginHostUnavailable` tool errors without crashing core, drops stale generation handles, and stops crash-looping after the restart budget (`3` deaths per `600s` window).
   - Unmounting/reloading disposes all child registrations atomically with zero leaked tools, hooks, routes, or tasks.
5. **Thin Legacy Adapter (`core/kernel/legacy_adapter.py`):**
   - Wraps legacy `register(ctx)` Hermes tool/provider plugins cleanly into an `apply(ctx)` entry executed strictly inside `PluginHost` with explicit Operator-approved `PermissionSet` (zero legacy special cases inside `core/kernel/bus.py`).

---

## 4. Required Tests (`G-PLG-1`)
`tests/deification/test_wp10_plugin_host.py`:
1. Real subprocess `PluginHost` mounts an isolated plugin, executes its tool over framed JSON RPC, unmounts cleanly, and verifies zero dangling tools/hooks/routes.
2. Env-scrub test: parent sets synthetic `OPENAI_API_KEY="sk-parent-secret"` + `PLUGIN_ALLOWED_KEY="ok-123"`; child plugin sees `PLUGIN_ALLOWED_KEY` ONLY and `OPENAI_API_KEY is None`.
3. Parent-side capability bypass test: child sends forged raw RPC requesting undeclared route / undeclared `vps_broker` / `ui_widget: sandboxed_iframe` when manifest says `none` → parent rejects with `PermissionError`.
4. Crash-containment & restart-budget test: plugin exits via `os._exit(137)` → core survives, tool returns clean error, crash-loop stops after budget.
5. Legacy adapter test: frozen legacy `register(ctx)` Hermes plugin loads inside `tier: isolated` and registers a working tool cleanly.
6. `scripts/deify_check.sh` passes completely.
