# Codex Security Gate Brief — `G-API-1` (WP-08: Hardened FastAPI Server, Auth, WS & Audio Relay)

> **Assigned Agent:** **Codex** (Fresh Adversarial Read-Only Audit Session) + **Antigravity** (Integration Sign-Off)  
> **Target Branch:** `deify/wp-08-hardened-fastapi-server`  
> **Reference Contracts:**
> - `docs/deification/02-CONTRACTS.md` (**Contract C & Contract D.1**)
> - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-API-1` & `G-RBAC-1`**)
> - `docs/deification/tickets/WP-08-hardened-fastapi-server.md`

---

## 1. Threat Model & Adversarial Audit Scope
Assume an untrusted internet user, a malicious cross-origin website (CSRF), a compromised `Viewer` or `Member` account, or an attacker probing WebSocket tickets and audio endpoints. Audit `core/server/*` and `tests/deification/test_wp08_server_security.py` and issue a binding verdict (`SECURITY-APPROVED` or `CHANGES-REQUIRED`).

---

## 2. Mandatory Adversarial Audit Checklist

### A. Default-Deny Authentication, Cookies & CSRF
1. Is EVERY `/api/*` endpoint authenticated by default except explicit `/api/health` and `/api/auth/*` login/challenge routes?
2. Do session cookies enforce `HttpOnly=True`, `Secure=True` (unless explicit dev flag), `SameSite="strict"`, signed/opaque server-side session storage, and rotation on login/logout?
3. Does CSRF protection enforce strict `Origin` (or `Referer` fallback) matching against configured allowed origins on ALL state-changing HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`), rejecting missing/mismatched `Origin` with `403`?
4. Are WebAuthn / TOTP login flows protected against replay, timing side channels, and brute-force lockout?

### B. One-Use WebSocket Tickets & Team-Room Authorization
5. Are `/api/ws/ticket` tokens cryptographically random (`>= 32` bytes), bound to `(user_id, session_id)`, expiring in `<= 30s`, and atomically single-use (concurrent second connect rejected)?
6. Does `/api/ws` validate Origin header on upgrade, re-verify workspace membership & role from DB, block `Viewer` from `message.send`, respect `session.trigger_mode == "mention"`, and acquire workspace turn lock before model execution?

### C. RBAC & Multi-Tenant Workspace Isolation
7. Can `Viewer` write messages, upload files, create workspaces, or invoke tools over REST or WS? Must return `403`.
8. Can `Member` touch `/api/providers/*`, `/api/plugins/*` mutations, `/api/vps/action` (Tier 1/2), `/api/audit` global records, or another user's private workspace/session/file? Must return `403`.
9. Do file browse/upload/download routes use canonicalized/FD-anchored workspace paths (`core/storage/workspaces.py` / `tools/file_tools_paths.py`), signed single-use download tickets, and safe `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`?
10. Does `DELETE /api/workspaces/{id}?wipe=true` cleanly trigger full secure wipe (`WP-07`) and kill active sessions?

### D. Audio Relay & Error Sanitization
11. Does `/api/audio/transcribe` enforce a hard streaming `<= 25 MiB` payload limit (not buffering unbounded bodies in RAM before rejecting `413`) and real media validation?
12. Are upstream LLM/ASR/TTS API keys, internal URLs, and raw tracebacks completely scrubbed from HTTP responses, WebSocket frames, and logs?
13. Does global middleware emit `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` (or CSP `frame-ancestors 'none'`), and strict CSP?

---

## 3. Required Verification Commands
```bash
scripts/deify_check.sh --hygiene --python
PYTHONPATH=. python3 -m pytest -q --noconftest -o addopts="" tests/deification/test_wp08_server_security.py
```

---

## 4. Required Sign-Off Output
Reply using the canonical sign-off block from `docs/deification/04-SECURITY-AUDIT-GATES.md` §2 (`SECURITY-APPROVED` or `CHANGES-REQUIRED` with exact file/line findings).
