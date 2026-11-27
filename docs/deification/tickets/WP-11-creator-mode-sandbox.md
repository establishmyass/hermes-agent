# WP-11 — Gated Creator Mode & Ephemeral Test Sandbox (`core/kernel/creator.py`)

> **Pipeline Assignment:** **Codex** (Primary Workhorse) · **Gate:** Fresh Read-Only **Codex `G-PLG-2`** + Antigravity Integration

---

## 1. Objective
Implement **Gated Creator Mode** per **Contract B.5**: allow the agent to scaffold, edit, and verify new plugins & UI widgets strictly inside `/data/plugins/.staging/`, test them in a **separate throwaway sandboxed child process** before touching the live runtime, and promote them through a strict permission gate (Owner approval by default, with explicit Owner-authorized auto-approve strictly limited to zero-privilege plugins).

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main` (after `WP-10` merges)
- **Working branch:** `deify/wp-11-creator-sandbox`
- **Canonical Contracts:** `docs/deification/02-CONTRACTS.md` (**Contract B.5**), `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-PLG-2`**)
- **Files Allowed:**
  - `core/kernel/sandbox_runner.py` (throwaway child-process test runner with `RLIMIT_AS` 256 MB cap, `15s` wall-clock timeout, empty env, `network_egress: none`, `secrets: []`, `external_control: none`, read-only fixtures)
  - `core/kernel/creator.py` (`CreatorManager`: stage revision under `.staging/<plugin_id>/<rev>/`, run sandbox verification suite, compute permission diff, enforce promotion gate, atomic promote to `/data/plugins/active/<plugin_id>` + hot-load on `ServiceKernel`)
  - `tools/creator_tool.py` (agent-callable `plugin_create_stage`, `plugin_test_stage`, `plugin_submit_for_approval` tools)
  - `tests/deification/test_wp11_creator_sandbox.py`

---

## 3. Concrete Security & Engineering Requirements
1. **Strict Staging Containment:** Agent-authored plugin files are written ONLY under `<data_root>/plugins/.staging/<plugin_id>/<rev>/` with canonicalized path checks (zero `..`/symlink escape into `/data/plugins/active/` or core code). Staged files are NEVER imported into the main process.
2. **Separate Ephemeral Test Sandbox (`sandbox_runner.py`):**
   - Spawns a fresh throwaway child process with `RLIMIT_AS` (256 MiB), `RLIMIT_CPU` (15s) + parent wall-clock kill (`15s`), empty scrubbed env (`secrets: []`), zero network helpers, zero VPS broker access.
   - Runs automated checks:
     1. Strict `plugin.yaml` validation + hard reject if `tier != "isolated"`.
     2. Clean `apply(ctx)` import & registration against an ephemeral in-sandbox `ServiceKernel`.
     3. Tool schema & declarative UI schema validation + plugin-supplied `test_*.py` smoke tests.
     4. Clean `unmount()` / `dispose()` check confirming zero dangling registrations or background threads.
   - Returns structured `SandboxReport {passed, duration_ms, tools_registered, ui_slots, test_output, errors}`.
3. **Hard Escalation Gate on Promotion:**
   - Default (`auto_approve_requested=False`): creates a pending staging approval record with diff, `SandboxReport`, and full `PermissionSet`; waits for explicit `Owner` approval via API/UI.
   - **Explicit Owner-Authorized Auto-Approve (`auto_approve_authorized_by_owner=True`):** Allowed to auto-promote ONLY if ALL of the following hold simultaneously:
     - `SandboxReport.passed == True`
     - `manifest.tier == "isolated"`
     - `manifest.permissions.secrets == ()`
     - `manifest.permissions.network_egress in ((), ("none",))`
     - `manifest.permissions.external_control == "none"`
     - `manifest.permissions.workspace_fs in ("none", "ro")`
     - `manifest.permissions.ui_widget in ("none", "declarative")` (NEVER `sandboxed_iframe`!)
   - Any plugin requesting secrets, egress, VPS broker, `workspace_fs: rw`, `sandboxed_iframe`, or `tier: kernel` MUST halt and require explicit Owner confirmation even when auto-approve is toggled on!

---

## 4. Required Tests (`G-PLG-2`)
`tests/deification/test_wp11_creator_sandbox.py`:
1. Staging traversal attempt (`../active/evil`) fails with `PermissionError`.
2. Sandbox runner catches broken `apply()`, infinite loop (`timeout`), excessive memory allocation, and leaked disposer cleanly without crashing parent.
3. Zero-privilege valid plugin passes sandbox; default mode queues for Owner approval; explicit Owner-authorized auto-approve promotes & hot-loads cleanly.
4. **Escalation Block Test:** Even with `auto_approve_authorized_by_owner=True`, plugins requesting ANY of `secrets: ["X"]`, `network_egress: ["*"]`, `external_control: "tier0"`, `workspace_fs: "rw"`, `ui_widget: "sandboxed_iframe"`, or `tier: "kernel"` MUST NOT auto-promote and must require manual Owner approval (or reject for `tier: kernel`).
5. `scripts/deify_check.sh` passes completely.
