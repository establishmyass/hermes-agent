# WP-14 — PWA Ops & Control-Plane Views (`frontend/src/features/`)

> **Pipeline Assignment:** **Codex** (Primary Workhorse) · **Gate:** Fresh Read-Only **Codex `G-UI-1`** + Antigravity Integration

---

## 1. Objective
Build the dedicated **Control-Plane & Operations Views** inside the React PWA (`frontend/`): Live Tier 2 Host Broker Approval Queue & Handoff Card (deep-linking to the dedicated broker-exclusive HTTPS approval origin `https://approve.<domain>/broker-auth/challenge/{approval_id}` with `rel="noopener noreferrer"` so container-served JS NEVER shares an origin with host Passkey/TOTP verification!), CC-Switch LLM Provider & Failover Manager, Plugin Manager & Creator Mode Staging Review, VPS Status & Workspace File Browser, and Per-User/Workspace Usage & Audit Ledger.

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main` (after `WP-13`, `WP-06`, `WP-11` merge)
- **Working branch:** `deify/wp-14-control-plane-ui`
- **Canonical Contracts:** `docs/deification/02-CONTRACTS.md` (**Contract A.3, D.1**), `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-UI-1`**)
- **Files Allowed:**
  - `frontend/src/features/approvals/` (Live Tier 2 Approval Queue + Modal showing exact `method`, verbatim `argv`/diff, `action_hash`, countdown TTL, and completing WebAuthn assertion or TOTP **directly against `/broker-auth/approve`**)
  - `frontend/src/features/providers/` (CC-Switch-style Provider Manager: add/edit/delete `openai_chat`/`openai_responses`/`anthropic`/`gemini` endpoints, live Test Connection ping, masked key display only, drag/ordered Failover Groups per role `main`/`subagent`/`compression`/`vision`)
  - `frontend/src/features/plugins/` (Installed plugins list with permission badges, enable/disable/reload/remove, repo install, and **Creator Mode Staging Review** displaying code diff, `SandboxReport`, and requested `plugin.yaml` permissions with Approve/Reject)
  - `frontend/src/features/vps/` (Tier 0 live VPS metrics, systemd/container status, Tier 1 allowlisted actions, and Workspace File Browser with upload & signed one-use download tickets)
  - `frontend/src/features/usage/` (Per-user, per-workspace, per-session, per-model token/cache/USD usage ledger + monthly budget bars + filterable immutable Audit Log viewer)

---

## 3. Security Invariants (`G-UI-1`)
1. Tier 2 approval MUST hand off to the **dedicated, broker-exclusive HTTPS approval origin** (`VITE_BROKER_APPROVAL_ORIGIN`, e.g., `https://approve.<domain>/broker-auth/challenge/{approval_id}`, opened with `rel="noopener noreferrer"`), NEVER sharing the PWA origin with `/broker-auth/approve` and visibly displaying `action_hash` + `approval_id` for Owner cross-check.
2. Zero raw LLM/ASR/TTS/plugin secrets ever rendered or cached in browser state (`localStorage` / `sessionStorage`).
3. All views covered by Vitest unit/component tests; `scripts/deify_check.sh --frontend` and `vite build` pass cleanly.
