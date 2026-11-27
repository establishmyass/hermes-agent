# WP-15 — Declarative JSON-UI Renderer & Sandboxed Plugin Iframe Bridge (`frontend/src/plugin-bridge/`)

> **Pipeline Assignment:** **Codex** (Primary Workhorse) · **Gate:** Fresh Read-Only **Codex `G-UI-2`** + Antigravity Integration

---

## 1. Objective
Implement the **Zero-XSS Plugin UI Extension Layer** per **Contract D.2** so plugins and Creator-Mode mini-apps can extend the PWA safely without ever touching the auth DOM, session cookies, or Tier 2 approval flows.

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main` (after `WP-14` merges)
- **Working branch:** `deify/wp-15-sandboxed-plugin-ui`
- **Canonical Contracts:** `docs/deification/02-CONTRACTS.md` (**Contract D.2**), `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-UI-2`**)
- **Files Allowed:**
  - `frontend/src/plugin-bridge/DeclarativeRenderer.tsx` (strict schema-driven React renderer for `form`, `table`, `metric_card`, `markdown`, `action_button`, `log_stream` — ZERO `dangerouslySetInnerHTML`, strict URL scheme allowlist `https:`/`http:` only, rejecting `javascript:`/`data:` links)
  - `frontend/src/plugin-bridge/SandboxedIframeHost.tsx` (renders `sandboxed_iframe` widgets inside `<iframe sandbox="allow-scripts" referrerPolicy="no-referrer">` with opaque origin — NO `allow-same-origin`, NO `allow-top-navigation`, NO `allow-popups`, strict CSP meta `default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src data: blob:; connect-src 'none'`)
  - `frontend/src/plugin-bridge/rpcBridge.ts` (narrow typed `window.postMessage` RPC router validating `event.source === iframe.contentWindow`, strict message schema, and forwarding ONLY declared `plugin.rpc.call` actions to `/api/plugins/<plugin_id>/rpc`, explicitly blocking any `auth.*`, `approval.*`, or cross-plugin calls)
  - `frontend/src/plugin-bridge/__tests__/` (adversarial XSS, `javascript:` link, iframe sandbox attribute, forged `postMessage`, and unauthorized RPC tests)

---

## 3. Security Invariants (`G-UI-2`)
1. `DeclarativeRenderer` never injects raw HTML, never evaluates strings, and strips unsafe URL schemes.
2. `SandboxedIframeHost` asserts exact `sandbox="allow-scripts"` (never `allow-same-origin` or `allow-top-navigation`) so the iframe has an opaque origin incapable of reading `document.cookie`, `localStorage`, or parent DOM, or calling `/api/*` or `/broker-auth/*` directly.
3. `rpcBridge` drops messages from unknown `event.source`, blocks any attempt to invoke Tier 2 approvals or another plugin's namespace, and rate-limits bridge calls.
4. `scripts/deify_check.sh --frontend` passes cleanly.
