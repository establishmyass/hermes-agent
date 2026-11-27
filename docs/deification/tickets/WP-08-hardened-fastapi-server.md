# WP-08 — Hardened FastAPI REST, WebSocket, Auth & Audio Relay Server (`core/server/`)

> **Pipeline Assignment:** **Codex** (Primary Security Builder) · **Pi** (Standby Backup Only)  
> **Security Gate:** **Codex Gate `G-API-1`** (`docs/deification/04-SECURITY-AUDIT-GATES.md` §1) + Antigravity Integration Verification  
> **Privacy Classification:** `SECURITY-BOUNDARY` — Codex & Antigravity lane (NOT for Claude Code).

---

## 1. Objective
Implement the clean, single-surface FastAPI server (`core/server/`) replacing Hermes's tangled multi-surface `web_server.py` / `web_routers/` sprawl with one hardened API serving the clean-slate React PWA per **Contract D.1**: WebAuthn Passkey + TOTP authentication, strict CSRF & cookie hygiene, single-use ticketed WebSockets with multi-human team room presence, RBAC-gated workspace/provider/plugin/VPS routes, and server-side `/api/audio/*` relay so API keys never reach the browser.

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main` (after `WP-02`, `WP-03`, `WP-06`, `WP-07` merge)
- **Working branch:** `deify/wp-08-hardened-fastapi-server`
- **Canonical references:**
  - `docs/deification/02-CONTRACTS.md` (**Contract C & Contract D.1**)
  - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-API-1` & `G-RBAC-1`**)
- **Allowed to create / modify:**
  - `core/server/__init__.py`
  - `core/server/app.py` (FastAPI factory, strict security headers middleware, global error sanitizer, SPA static mount)
  - `core/server/auth.py` (WebAuthn Passkey + TOTP login, signed HttpOnly `SameSite=Strict` session cookies, CSRF `Origin`/`Referer` guard on all non-GET/HEAD/OPTIONS routes, FastAPI RBAC dependency helpers `require_user`, `require_owner`, `require_workspace_role`)
  - `core/server/ws.py` (one-use 30s `/api/ws/ticket` store + `/api/ws` multiplexed room chat, streaming turn deltas, tool events, live presence, typing indicators, approval notifications)
  - `core/server/routes_workspaces.py` (workspaces CRUD, membership, sessions, canonicalized file browse/upload/signed-download-tickets, `.tar.gz` export, `DELETE ?wipe=true`)
  - `core/server/routes_audio.py` (`/api/audio/transcribe`, `/api/audio/speak`, `/api/audio/live` server-side relay backed by `ASRProvider`/`TTSProvider`, strict payload size caps, zero key exposure)
  - `core/server/routes_providers.py` (`Owner`-only CC-Switch CRUD for `core/llm/store.py` + `POST /api/providers/{id}/test` + failover groups)
  - `core/server/routes_vps.py` (RBAC-gated `/api/vps/status` & `/api/vps/action` delegating to `core/vps_client.py`; Tier 2 returns challenge metadata for direct PWA submission to `/broker-auth/approve`)
  - `core/server/routes_usage.py` (`/api/usage/summary` & `/api/audit` scoped by RBAC)
  - `tests/deification/test_wp08_server_security.py`
- **Forbidden to touch:**
  - `docs/deification/*`, `broker/*`, `frontend/*`

---

## 3. Concrete Security & Behavioral Requirements
1. **Session & CSRF Hardening:**
   - Session cookies MUST set `HttpOnly=True`, `Secure=True` (configurable only for explicit `--dev-http` local testing), `SameSite="strict"`.
   - Every state-changing HTTP request (`POST`, `PUT`, `PATCH`, `DELETE`) MUST validate `Origin` (or `Referer` fallback) against configured allowed origins; cross-origin state writes return `403`.
2. **One-Use WebSocket Tickets:**
   - `POST /api/ws/ticket` mints a cryptographically random 32-byte URL-safe ticket bound to `(user_id, session_id)` with `TTL <= 30s`.
   - Consuming `/api/ws?ticket=...` deletes the ticket atomically; any second connection attempt with the same ticket returns `4401` / `403`.
3. **RBAC on Every Route (Fail Closed):**
   - Default-deny auth dependency on the entire `/api/*` router (explicit allowlist ONLY for `/api/health` and `/api/auth/*`).
   - `Viewer` receives `403` on message send, file upload, tool invocation, and WS `message.send`.
   - `Member` receives `403` on `/api/providers/*`, `/api/plugins/*` mutations, `/api/vps/action` (Tier 1/2), and any workspace they are not a member of.
4. **Team-Room Concurrency & `@agent` Trigger:**
   - Broadcasts human messages and presence to all connected room members in real time.
   - Respects `session.trigger_mode == "mention"` (only invokes agent turn loop when `@agent` is mentioned; otherwise records human-to-human chat cleanly).
   - Acquires workspace session turn lock (`WP-07`) before starting a model turn so concurrent prompts queue cleanly without corrupting prompt cache.
5. **Audio Relay Privacy:**
   - `/api/audio/transcribe` enforces strict body limit (`<= 25 MiB`) and allowed audio MIME types; `/api/audio/speak` streams audio back cleanly. Upstream API keys or internal URLs NEVER appear in response headers or error payloads.

---

## 4. Required Security & Integration Tests (`G-API-1`)
Create `tests/deification/test_wp08_server_security.py` (FastAPI `TestClient`):
1. Unauthenticated requests to every non-auth `/api/*` route return `401`.
2. Cross-origin `POST` with mismatched `Origin: https://evil.example` returns `403` even with a valid session cookie.
3. WS ticket replay test: first WS connect succeeds; immediate second connect with the same ticket is rejected; expired ticket (`> 30s`) is rejected.
4. Full RBAC enforcement test (`Owner`, `Member`, `Viewer`) across `/api/providers`, `/api/workspaces`, `/api/vps/action`, and WS `message.send`.
5. Audio relay test: oversized upload rejected (`413`); simulated upstream provider exception containing a fake API key is scrubbed before returning HTTP error.
6. `scripts/deify_check.sh` passes completely.
