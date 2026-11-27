# Deification — Strict Subsystem Interface Contracts (v1)

> **Purpose:** Every component implemented by Codex (or Pi backup) and audited by fresh read-only Codex security gates MUST conform to these contracts. Changes to contracts require Antigravity (Architect) sign-off.

---

## Contract A — Go VPS Host Broker (Unix Socket RPC & Tier 2 Auth)

### A.1 Transport & Host Isolation
- **Socket path (host):** `/run/agent-broker/broker.sock` lives in a dedicated directory owned by `broker:agent-container` (directory mode `0750`, socket mode `0660`). Bind-mount `/run/agent-broker:/run/agent-broker:ro` into the container (NEVER bind-mount the individual `.sock` file). The service preserves the directory on stop and atomically publishes the socket there on startup so clients reconnect by pathname after a disconnect. The host keeps the startup lock in a separate, unmounted directory owned by the broker with mode `0700` (default `/run/agent-broker-lock/broker.lock`, configurable with `--lock-file`).
- **Framing:** Newline-delimited JSON-RPC 2.0 (max frame size `1 MiB`, hard read/write timeout `30s`; output-bearing responses `systemd.logs`, `container.logs`, `audit.tail`, and `host.exec` are capped at 65,536 encoded bytes including the JSON-RPC envelope and trailing newline, with `truncated: true` when output is trimmed).
- **No ambient privilege leakage:** The broker reads its static policy from `/etc/agent-broker/policy.yaml` (owned `root:root`, mode `0640`, NOT mounted into the container). The container can NEVER modify broker policy.

### A.2 Privilege Tiers & Method Table

| Tier | Policy | RPC Methods | Approval Requirement |
| :--- | :--- | :--- | :--- |
| **Tier 0** *(Read-Only)* | Auto-allow (Owner & allowed Members) | `host.metrics`, `systemd.status`, `systemd.logs`, `container.list`, `container.logs`, `audit.tail` | Host-signed principal token. |
| **Tier 1** *(Allowlisted Ops)* | Auto-allow (`Owner` role only) + immutable audit | `systemd.restart(unit)`, `container.start/stop/restart(id)`, `container.deploy(stack)`, `proxy.reload()`, `script.run(preset_name, args)` | Host-signed principal token with the owner role plus static allowlist check in `/etc/agent-broker/policy.yaml` (containers restricted to label `managed-by=deified-agent`; units restricted to explicit allowlist). |
| **Tier 2** *(Privileged / Arbitrary)* | **Deny by default** unless accompanied by valid host-issued approval token | `host.exec(argv, cwd, timeout)`, `host.file_patch(path, diff)`, `firewall.apply(rule)`, `systemd.unit_write(unit, content)` | **Host-Verified WebAuthn Passkey or TOTP Challenge** (see A.3). |

#### Tier 0 and Tier 1 principal tokens

A trusted host issuer authenticates the actor, determines their role, and signs the requested operation. Configure `tier1_hmac_key_file` with the absolute path to a file directly under `/etc/agent-broker/` containing 32 random bytes. Use a root-owned `0640` or stricter file, grant the broker read access, and keep the key off the agent container. Omitting the setting denies both tiers.

The issuer supplies `params.principal_token` as `<expiry>.<hex HMAC-SHA256>`. Expiry is decimal Unix time in seconds and must be in the next 120 seconds. Compute the MAC over a UTF-8 JSON array of strings encoded with Go's compact `encoding/json.Marshal` (including HTML escaping), in this order:

```text
["agent-broker/principal/v1", expiry, raw_json_rpc_id, method, actor_user_id, actor_role, workspace_id, unit, container_id, preset_name, max_lines, ...script_args]
```

Use the exact JSON literal for the RPC ID (including quotes for a string ID), empty strings for unused target fields, the effective decimal `max_lines` (default `"50"`, including for methods without that parameter), and one array element per script argument in order. The assertion authorizes that exact request until expiry. Repeating it within that window can repeat the operation.

The broker reserves audit capacity before admission. Saturation returns `-32004 RATE_LIMITED`. Admitted outcomes stay queued through a response timeout until the writer finishes. For Tier 1 the broker journals an `allow` before dispatch and a `completed` or `failed` entry with the same `request_id` and RPC `error_code` afterward (zero on success). A lone authorization leaves the outcome unknown. `audit.tail` returns the newest complete records that fit in a 65,536-byte NDJSON response and sets `truncated` when it drops older requested records.

### A.3 Forgery-Resistant Tier 2 Approval Flow
Even if an attacker achieves **full RCE inside the rootless container**, they MUST NOT be able to forge a Tier 2 approval:

1. Agent calls `vps_control` (Tier 2 method) → container sends `tier2.request_challenge(action_hash, summary, actor_user_id)` over Unix socket to Go Broker.
2. Go Broker generates an ephemeral `approval_id` + single-use cryptographic `challenge` (TTL `120s`, bound strictly to `SHA256(canonical_json(method, params))`).
3. Container notifies the Web PWA (`https://agent.<domain>`) that `approval_id` is awaiting approval and renders a link (`rel="noopener noreferrer"`) to the **dedicated, broker-exclusive HTTPS approval origin** (`https://approve.<domain>/broker-auth/challenge/{approval_id}`).
4. **Crucial Browser Origin Isolation Boundary:** Caddy serves `https://approve.<domain>` **EXCLUSIVELY** from the Go Host Broker's `/run/agent-broker-auth/approve.sock` and **NEVER** serves a single byte of container HTML, JS, or Service Worker on that origin (preventing same-origin DOM/ServiceWorker hijacking under full container RCE). The Owner inspects the broker-rendered canonical action summary & `action_hash` on `https://approve.<domain>`, and submits the WebAuthn assertion (bound to `origin = https://approve.<domain>`, `rpId = approve.<domain>`) or RFC 6238 TOTP code + session binding directly to `https://approve.<domain>/broker-auth/approve`. Requests carrying the PWA origin are rejected with HTTP `403` and journaled.
5. Go Broker verifies the WebAuthn signature / TOTP against `/etc/agent-broker/owner_credentials.json`, marks `approval_id` approved, and executes the exact hashed action (or returns a one-time execution receipt bound to `action_hash`).
6. Every Tier 0/1/2 request, denial, and execution appends a hash-chained JSONL entry to `/var/log/agent-broker/audit.jsonl` (host-only writable).

### A.4 Request / Response Envelope
```json
// Request (Container -> Go Broker)
{
  "jsonrpc": "2.0",
  "id": "req_01J...",
  "method": "systemd.restart",
  "params": {
    "unit": "caddy.service",
    "actor_user_id": "usr_owner_1",
    "actor_role": "owner",
    "principal_token": "<expiry>.<host-generated-mac>",
    "workspace_id": "ws_ops_1",
    "approval_id": null
  }
}

// Error codes
// -32001 POLICY_DENIED        (method/target not in allowlist)
// -32002 APPROVAL_REQUIRED    (data: { approval_id, expires_at, action_hash, summary })
// -32003 APPROVAL_INVALID     (expired, mismatched action_hash, or failed WebAuthn/TOTP)
// -32004 RATE_LIMITED
```

---

## Contract B — Hybrid Cordis-Style Python Plugin SDK (`apply(ctx)`) & Sandboxed Creator Mode

### B.1 Core Design (Inspired by `deepseek-harness` / Cordis)
One unified lifecycle replaces Hermes's 6 separate discovery loaders. Every plugin exports `apply(ctx: PluginContext) -> None` (or `async def apply(ctx)`). **Every registration returns a disposer tracked by `ctx`**, so unloading or reloading a plugin atomically tears down every tool, hook, service, HTTP route, provider, and UI widget it created with zero leaked state.

```python
from kernel.sdk import PluginContext, ToolSpec, UISlotSpec

def apply(ctx: PluginContext) -> None:
    # Declare required services (Cordis-style DI; waits/activates cleanly)
    ctx.inject(["storage", "http_client"], lambda sub: _mount(sub))

def _mount(ctx: PluginContext) -> None:
    ctx.register_tool(ToolSpec(name="...", schema={...}, handler=...))
    ctx.on("before_tool_call", my_guard_hook)
    ctx.register_provider("web_search", MySearchProvider())
    ctx.register_ui_slot(UISlotSpec(slot="sidebar", mode="declarative", schema={...}))
    ctx.on_dispose(cleanup_resources)
```

### B.2 Declarative Capability Manifest (`plugin.yaml`)
Every plugin (builtin, community, or agent-created) declares its exact surface and permissions upfront:

```yaml
id: "community.remote-ssh"
version: "1.0.0"
name: "Remote SSH Manager"
tier: "isolated" # "kernel" (first-party builtins only) | "isolated" (mandatory for community & Creator Mode)
entry: "plugin:apply"
inject: ["storage"]
provides: ["service.remote_ssh"]
permissions:
  secrets: ["SSH_KNOWN_TARGETS"]       # Only listed secrets injected into plugin host scope
  network_egress: ["*"]                # Explicit domain/CIDR list, "none", or "*" (shown prominently at install)
  workspace_fs: "ro"                   # "none" | "ro" | "rw"
  vps_broker: "none"                   # "none" | "tier0" | "tier1" (plugins NEVER receive raw Tier 2 bypass)
  ui_widget: "declarative"             # "none" | "declarative" | "sandboxed_iframe"
  routes: ["/api/plugins/remote-ssh/*"]
```

### B.3 Two Execution Tiers
1. **`tier: kernel` (Trusted Builtins only):** Runs in-process inside the reversible `apply(ctx)` bus for zero-overhead core services (built-in tools, 4-wire LLM core, workspace storage, cron). Never selectable by third-party or Creator-Mode installs.
2. **`tier: isolated` (Mandatory for Community & Creator-Mode plugins):** Runs in an out-of-process `PluginHost` child process (evolved from `hermes_cli/plugin_host.py` + `plugin_host_wire.py`) with:
   - Scrubbed process environment (zero ambient container/LLM secrets; only manifest-approved secrets passed per scope).
   - Framed JSON RPC proxy over stdio/pipe with load-generation tags and crash-restart budget.
   - Strict policy enforcement on `ctx` calls (a plugin without `vps_broker: tier0` gets `PermissionDenied` before any socket call leaves the process).

### B.4 Thin Legacy Hermes Adapter
- A small standalone adapter (`kernel/legacy_adapter.py`) wraps legacy Hermes tool/provider plugins (`register(ctx)` + `plugin.yaml` without `tier:`) and mounts them strictly inside `tier: isolated` with explicit user-confirmed permissions. Zero legacy special cases allowed inside `kernel/bus.py`.

### B.5 Gated Creator Mode (Mandatory Ephemeral Sandbox Before Main)
When the agent creates or modifies a plugin:
1. **Stage:** Code & `plugin.yaml` are written strictly to `/data/plugins/.staging/<plugin_id>/<rev>/` (never directly to active plugins).
2. **Separate Test Sandbox Process:** Kernel spawns a **throwaway, isolated test-sandbox child process** (`kernel.sandbox_runner`) with `network_egress: none`, `secrets: []`, `vps_broker: none`, strict CPU/RAM/wall-clock limits (`15s`, `256 MB`), and read-only fixture mounts.
3. **Automated Sandbox Verification Suite:**
   - Valid `plugin.yaml` schema + forced `tier: isolated` (hard rejection if `tier: kernel` requested).
   - Clean `apply(ctx)` import & registration check.
   - Plugin-supplied smoke tests + schema validation for every registered tool/UI slot.
   - Clean `dispose()` teardown check (verifies zero dangling tasks/registrations).
4. **Promotion Gate:**
   - **Default:** Emits a `plugin.approval_required` card to the Web PWA displaying diff, sandbox test report, and requested permissions; requires `Owner` click to promote to `/data/plugins/active/` and hot-load.
   - **Explicit User-Authorized Auto-Approve:** If the `Owner` explicitly toggled/authorized auto-approve for the current request, plugins that pass the sandbox AND request **zero elevated permissions** (`secrets: []`, `vps_broker: none`, `workspace_fs != rw` outside current workspace) may auto-promote immediately. Requests touching secrets, VPS broker, or `sandboxed_iframe` UI ALWAYS require explicit Owner confirmation.

---

## Contract C — Multi-User RBAC, Project/Engagement Workspaces & Metering (SQLite WAL)

### C.1 Roles & Capability Matrix
Replaces Hermes's multi-`HERMES_HOME` multiplexing with native SQLite tables:

| Capability | `Owner` | `Member` | `Viewer` |
| :--- | :---: | :---: | :---: |
| Chat / invoke `@agent` in authorized workspaces | Yes | Yes | No (read-only) |
| Create personal workspaces | Yes | Yes | No |
| Create/manage team workspaces & membership | Yes | Policy-configurable | No |
| Use built-in workspace tools (shell, browser, search, voice) | Yes | Yes (scoped to workspace) | No |
| VPS Host Broker Tier 0 (read metrics/status) | Yes | Optional per-user grant | No |
| VPS Host Broker Tier 1 / Tier 2 | Yes (Tier 2 host-verified) | **Never** | **Never** |
| Install/approve Plugins & configure LLM Providers/Keys | Yes | **Never** | **Never** |
| Export / Secure-Wipe a workspace | Yes | Own personal workspaces | No |

### C.2 Core SQLite Tables (Extending `persistence/sqlite/`)
- `users (id, username, display_name, role, webauthn_creds_json, totp_secret_enc, token_budget_monthly, usd_budget_monthly, disabled_at, created_at)`
- `workspaces (id, slug, name, kind ['personal'|'team'|'engagement'], owner_user_id, root_path, browser_profile_path, memory_namespace, default_model_group, status ['active'|'archived'|'wiped'], created_at)`
- `workspace_members (workspace_id, user_id, workspace_role ['admin'|'editor'|'viewer'], added_at)`
- `sessions (id, workspace_id, title, mode ['solo'|'team_room'], trigger_mode ['always'|'mention'], created_by_user_id, active_turn_lock_id, created_at, updated_at)`
- `messages (id, session_id, seq, role, actor_user_id, content_json, tool_calls_json, created_at)` — strictly serialized per `session_id` via an in-memory + DB turn lock so concurrent human messages in team rooms queue cleanly without breaking prompt caching.
- `usage_ledger (id, session_id, workspace_id, actor_user_id, provider_id, model, wire_style, task, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens, estimated_cost_usd, created_at)` — builds directly on Hermes's `persistence/conversation/usage.py` semantics.
- `audit_events (id, actor_user_id, workspace_id, category, action, target, decision, metadata_json, created_at)`

### C.3 Workspace Isolation & Lifecycle Guarantees
- **Filesystem:** `/data/workspaces/<workspace_id>/files/` — `read_file`/`write_file`/`patch`/`search_files`/`terminal` enforce canonicalized path containment within this root (no `../` or symlink escapes into other workspaces or `/data/secrets/`).
- **Browser:** `/data/workspaces/<workspace_id>/browser/` — dedicated Chromium `user_data_dir` so cookies, logins, and targets from Engagement A never leak into Engagement B.
- **Memory:** All memory entries & FTS5 search queries filter strictly by `workspace_id`.
- **Export & Secure Wipe:**
  - `POST /api/workspaces/{id}/export` produces a signed `.tar.gz` bundle of chat transcript, usage ledger, memory, and workspace files (excluding secrets).
  - `DELETE /api/workspaces/{id}?wipe=true` kills active workspace processes & Chromium instances, recursively unlinks workspace files + browser profile, purges workspace SQLite rows, runs `PRAGMA incremental_vacuum`, and writes an audit record.

---

## Contract D — Clean-Slate React PWA API & Sandboxed Plugin UI Protocol

### D.1 Backend HTTP & WebSocket Surface (Single FastAPI App)
- **Auth:** `POST /api/auth/webauthn/begin|finish`, `POST /api/auth/totp/verify`, `POST /api/auth/logout`, `GET /api/auth/me` (HttpOnly, Secure, SameSite=Strict session cookie; CSRF origin validation on all state-changing routes).
- **Workspaces & Sessions:** `/api/workspaces/*`, `/api/workspaces/{id}/sessions/*`, `/api/workspaces/{id}/files/*` (signed one-use download tickets), `/api/workspaces/{id}/export`.
- **Live Chat & Presence WS:** `POST /api/ws/ticket` → `GET /api/ws?ticket=...` (one-use 30s ticket). Multiplexes:
  - Client → Server: `message.send`, `turn.interrupt`, `presence.ping`, `room.typing`
  - Server → Client: `turn.delta`, `tool.start`, `tool.result`, `message.committed`, `approval.requested`, `approval.resolved`, `presence.update`, `plugin.state_changed`
- **Audio Relay (Keys Stay Server-Side):** `POST /api/audio/transcribe` (ASR), `POST /api/audio/speak` (TTS streaming), `WS /api/audio/live?ticket=...` (optional live voice turn).
- **LLM Control Plane (CC-Switch Style):** `GET/POST/PATCH/DELETE /api/providers`, `POST /api/providers/{id}/test`, `GET/PUT /api/provider-groups` (active model + ordered failover lists).
- **Plugins & Creator Mode:** `GET /api/plugins`, `POST /api/plugins/install`, `POST /api/plugins/{id}/enable|disable|reload|remove`, `GET /api/plugins/staging`, `POST /api/plugins/staging/{id}/approve|reject`.
- **VPS Broker Proxy (Tier 0/1 & Tier 2 Initiation):** `GET /api/vps/status`, `POST /api/vps/action` (Tier 2 returns `approval_id` + `action_hash`; PWA completes WebAuthn/TOTP directly against Caddy-routed `/broker-auth/approve`).
- **Usage & Audit:** `GET /api/usage/summary?group_by=user|workspace|session|model`, `GET /api/audit`.

### D.2 Plugin UI Security Contract (Zero XSS into Auth/Approval DOM)
1. **Tier A — Declarative JSON-UI (Preferred Default):**
   - Plugins return typed JSON schema blocks (`form`, `table`, `metric_card`, `markdown`, `action_button`, `log_stream`) rendered natively by trusted React components in `frontend/src/plugin-bridge/DeclarativeRenderer.tsx`. Zero untrusted JS executes in the browser.
2. **Tier B — Sandboxed Iframe Widgets (For Rich Custom Mini-Apps / Creator Mode):**
   - Served from a separate isolated origin or opaque `sandbox="allow-scripts"` iframe (NO `allow-same-origin`, NO `allow-top-navigation`, NO `allow-forms` to parent origin, strict `Content-Security-Policy: default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src data: blob:; connect-src 'none'`).
   - All data & action calls traverse a narrow, versioned `window.postMessage` RPC bridge (`plugin.rpc.call`) checked by the backend against the plugin's declared `plugin.yaml` permissions.
   - **Invariant:** A compromised iframe widget can NEVER read session cookies, access localStorage, read other workspaces, or trigger/click a Tier 2 Host Broker approval.
