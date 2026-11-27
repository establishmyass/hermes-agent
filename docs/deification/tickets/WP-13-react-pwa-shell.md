# WP-13 — Clean-Slate React + TypeScript + Vite + Tailwind PWA Shell (`frontend/`)

> **Pipeline Assignment:** **Codex** (Primary Workhorse) · **Gate:** Antigravity UX & API Contract Verification

---

## 1. Objective
Scaffold the brand-new, ultra-lightweight, mobile+desktop **React + TypeScript + Vite + Tailwind PWA** under `frontend/` talking cleanly to `core/server/` (**Contract D.1**), replacing all deleted Hermes frontends (`apps/`, `web/`, `ui-tui/`).

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main` (after `WP-08` merges)
- **Working branch:** `deify/wp-13-react-pwa-shell`
- **Canonical Contracts:** `docs/deification/02-CONTRACTS.md` (**Contract D.1**)
- **Files Allowed:**
  - `frontend/` (fresh Vite + React 19 + TypeScript + Tailwind CSS v4 + Vitest + PWA manifest/service worker)
  - `frontend/src/api/` (typed REST client with `credentials: "include"` + one-use WS ticket client with reconnect/backoff)
  - `frontend/src/features/auth/` (WebAuthn Passkey + TOTP login/enroll views)
  - `frontend/src/features/workspaces/` (Workspace switcher for Personal/Team/Engagement, create modal, member RBAC management, signed Export download & Wipe confirmation)
  - `frontend/src/features/chat/` (Solo & Team-Room Chat: live streaming deltas, tool-call inspector cards, `@agent` mention trigger UI, multi-human presence & typing indicators, interrupt button)
  - `frontend/src/features/voice/` (Push-to-talk recorder → `POST /api/audio/transcribe`, TTS playback → `POST /api/audio/speak`, zero API keys in browser)

---

## 3. Concrete Requirements
1. **Lean & Fast:** Zero Electron, zero xterm/TUI PTY dependencies, clean minimal dependency tree, responsive mobile + desktop PWA layout (`manifest.webmanifest`, installable).
2. **Real Auth & WS Ticket Flow:** Uses HttpOnly cookies (`credentials: "include"`), never stores session tokens in `localStorage`, and acquires fresh one-use `/api/ws/ticket` on every WebSocket dial/reconnect.
3. **Role-Aware UI:** Cleanly hides/disables write controls for `Viewer` and Owner-only controls (Providers, Plugins, Tier 1/2 VPS) for `Member` (defense-in-depth UX matching backend RBAC).
4. **Tests:** `frontend/package.json` exposes `typecheck`, `test` (Vitest + React Testing Library), and `build` scripts so `scripts/deify_check.sh --frontend` passes cleanly.
