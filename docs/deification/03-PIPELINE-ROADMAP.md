# Deification — Solo-Antigravity Milestone Roadmap (v2.0)

> **Operating Model:** **Antigravity (`agy`)** directly owns planning, architecture, implementation, adversarial security self-audit, testing, and integration on `deify/main`. External CLI agents (Codex, Claude Code, Pi) and multi-worktree dispatch lanes are retired.

---

## 1. Engineering Principles

1. **One Clean Spine (`core/` + `broker/` + `frontend/` + `deploy/`):** Treat `core/` (`llm`, `storage`, `kernel`, `server`, `vps_client.py`) as the canonical architecture and remove leftover legacy Hermes server/plugin-loader paths instead of maintaining parallel ghosts.
2. **Container-Native Security Without Operator Censorship:**
   - Dedicated broker-exclusive HTTPS approval origin (`approve.<domain>`) separate from the container PWA origin (`agent.<domain>`).
   - `PluginHost` defaults to `bwrap` + `libseccomp` on bare hosts, with an explicit opt-in `container_subprocess` mode (scrubbed env, `RLIMIT_AS`, `close_fds`, parent-side capability enforcement, crash-restart budgets) for nested rootless `cap_drop: [ALL]` containers.
   - Zero artificial regex nanny filters blocking authorized operator tooling (`nmap`, `nuclei`, `curl`, fuzzers, custom scripts).
3. **Real Verification Gate:** Every milestone must pass `scripts/deify_check.sh` across active stacks (Python, Go `-race` + static build, Frontend typecheck/Vitest/Vite build) plus targeted P0/P1 trust-boundary tests (`TB-1`–`TB-6`) before advancing.
4. **Upstream Seam Preserved:** Keep `main` untouched (`1d15aad1df`) for selective upstream cherry-picks of turn-loop, prompt-cache, or compression improvements.

---

## 2. Four Shippable Milestones (A → D)

### Milestone A — Lock the Backend Foundation ("Clean Spine")
Consolidate and finish all backend foundation branches onto `deify/main`, remove temporary worktrees, and establish a 100% green Python + Go core:
- [x] **WP-00:** Blueprint, contracts, and lean harness (`scripts/deify_check.sh`)
- [x] **WP-01:** Amputation fork (`-2.23M` lines) + slim admin CLI (`hermes_cli/main.py`)
- [x] **WP-05:** Go Host Broker Core (`broker/` Tier 0/1, `SO_PEERCRED`, host-signed principal tokens, hash-chained audit, restart-safe socket dir)
- [x] **WP-07:** SQLite Multi-User RBAC, Project Workspaces, FTS5 `'secure-delete'` + WAL-truncated wipe, HMAC-signed exports (`core/storage/`)
- [x] **WP-09:** Unified Cordis `apply(ctx)` Service Bus (`core/kernel/bus.py`, `manifest.py`, `types.py`)
- [x] **WP-03 Merge:** Core ~14-tool consolidation, FD-anchored workspace file ops, HTTP ASR/TTS providers, `vps_control` seam
- [x] **WP-02 Finish & Merge:** 4-wire LLM core (`core/llm/`) — HPACK/h2 log guard, origin-change credential protection, signed Anthropic thinking persistence across SQLite reload, Anthropic replay cache breakpoint preservation
- [x] **WP-06 Finish & Merge:** Go Host Broker Tier 2 WebAuthn/TOTP + `core/vps_client.py` — dedicated broker-exclusive approval origin (`pwa_origin != origin`), atomic audit-vs-expiry consistency, journaled HTTP denials, 65,536-byte `host.exec` frame cap, production systemd unit + CLI startup wiring
- [x] **WP-10 Finish & Merge:** Out-of-process `PluginHost` + legacy adapter (`core/kernel/`) — fail-closed remaining legacy in-process external plugin importers (`providers/`, `hermes_cli/web_server_dashboard.py`, `plugins/memory/`), explicit `container_subprocess` mode
- [x] **Hygiene:** Prune stale worktrees & merged branches; verify full `scripts/deify_check.sh` green

### Milestone B — First Runnable End-to-End Product ("Living Vertical Slice")
Deliver a runnable, login-protected, browser-accessible agent with team collaboration and essential control-plane views:
- [x] **`core/server/` (WP-08):** Hardened FastAPI server — WebAuthn Passkey + TOTP auth, HttpOnly `SameSite=Strict` cookies, strict CSRF `Origin` checks, default-deny RBAC, single-use 30s WebSocket tickets, live team chat rooms (`@agent` mode, presence, turn locks), workspace file browse/upload/signed-download/export/wipe, `/api/providers/*` CC-Switch CRUD, `/api/vps/*` broker bridge, `/api/audio/*` server-side ASR/TTS relay, `/api/usage` & `/api/audit`.
- [x] **`frontend/` MVP + Core Control Plane (WP-13 + core WP-14):** React + TypeScript + Vite + Tailwind PWA — auth screens, workspace switcher, streaming team room chat + voice push-to-talk, CC-Switch LLM provider/failover manager, workspace file browser, VPS status + dedicated-origin Tier 2 approval handoff card, usage & audit viewer.
- [x] **Local E2E Verification:** Real FastAPI + Vite build + Go broker integration test suite.

### Milestone C — Extensibility Cornerstone ("Plugin Ecosystem & Creator Mode")
Prove safe extensibility at the edges without bloating core:
- [x] **Creator Mode & Ephemeral Test Sandbox (WP-11):** Path-jailed `.staging/`, throwaway resource-capped sandbox runner (`256 MiB`, `15s`, zero network/secrets/broker), TOCTOU tree-hash freeze before promotion, hard escalation lock under Owner auto-approve, `tools/creator_tool.py`.
- [x] **Plugin UI Bridge & Management UI (WP-15 + remaining WP-14):** Safe declarative JSON-UI renderer + `sandbox="allow-scripts"` opaque-origin iframe + typed `postMessage` bridge + Creator Mode Staging Review UI.
- [x] **3 Reference Isolated Plugins (WP-12):** Evict `tools/mcp_*.py` → `plugins/mcp-client`, evict `tools/environments/ssh.py` → `plugins/remote-ssh`, add `plugins/channel-telegram`.

### Milestone D — Hardened VPS Deploy Pack & Release Gate ("Deployable Fortress")
Turnkey production deployment for a 4–8 GB CPU VPS with full `TB-1`–`TB-6` proof:
- [ ] **Rootless Container & Modular Compose (WP-04 + WP-16):** Multi-stage `deploy/Dockerfile` (pinned SQLite `>= 3.51.3`, headless Chromium, UID `10001`, zero compilers/SUID/`docker-cli`, immutable `/opt/agent`, `tini`), `deploy/compose.yaml` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `/run/agent-broker:/run/agent-broker:ro`, profiles `public`/`searxng`/`local-voice`), `deploy/compose.tailscale.yaml`.
- [ ] **Origin-Isolated Caddy, Egress Firewall & Broker Installer:** `deploy/Caddyfile` (`agent.<domain>` vs. broker-only `approve.<domain>`), `deploy/egress-firewall.sh` (blocks `169.254.169.254/32`, link-local, host loopback; unrestricted authorized outbound traffic), idempotent `deploy/install-broker.sh`, and `deploy/README.md` runbook.
- [ ] **Final `TB-1`–`TB-6` Adversarial Verification Sweep** & full `scripts/deify_check.sh --all` green.

---

## 3. Checkpoint Cadence
Pause at the end of each milestone (**A → B → C → D**) with a concise verification summary before starting the next milestone.
