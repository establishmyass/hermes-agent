# Deification — Multi-Agent Pipeline & Milestone Roadmap (v1.1)

> **Audience:** Antigravity (Architect/Integrator) & Codex (Security Builder + Approval Gate).  
> **Privacy Rule:** Do NOT share this file or `01-ARCHITECTURE.md` / `04-SECURITY-AUDIT-GATES.md` with Claude Code. Claude Code operates strictly as an outsourced pure-code contractor fed self-contained, context-stripped technical specs under `docs/deification/tickets/clean-room/`.

---

## 1. Multi-Agent Pipeline Operating Model

### 1.1 Roles & Strict Information Boundaries

| Agent | Role | Owns | Information & Privacy Boundary |
| :--- | :--- | :--- | :--- |
| **Antigravity (`agy`)** | **Chief Architect & Integrator** | Master blueprint, contracts (`02-CONTRACTS.md`), sanitized Claude Code pure-code tickets, branch integration, cross-layer conflict resolution, milestone sign-off. | Sanitizes every outgoing Claude Code brief; strips all product intent, VPS topology, security doctrine, and operational context. |
| **Codex** | **Security Engineer, Host/Boundary Builder & Approval Gate** | Implements all security-critical boundaries (`WP-04` rootless container/egress, `WP-05`/`WP-06` Go Host Broker + Tier 2 WebAuthn/TOTP, `WP-08` auth/RBAC middleware, `WP-10`/`WP-11` plugin host & Creator Mode sandbox, `WP-16` hardened VPS deploy) AND runs blocking adversarial security gates (`04-SECURITY-AUDIT-GATES.md`) on every WP before merge. | Full access to architecture, contracts, and security audit gates. For Codex-authored WPs, a fresh adversarial review pass + Antigravity verification serves as the merge gate. |
| **Claude Code** | **Outsourced Pure-Code Worker** *(Zero Privacy Exposure)* | Pure, self-contained library, refactoring, schema, plugin extraction, and UI component tickets (`WP-01`, `WP-02`, `WP-03`, `WP-07`, `WP-09`, `WP-12`, `WP-13`, `WP-14`, `WP-15`). | **STRICT ZERO-PRIVACY WALL:** Never receives real VPS IPs, domains, keys, user lists, targets, operational use cases, security/host-broker architecture, or pipeline metadata. Works strictly from self-contained pure-code specs + synthetic fixtures. |
| **Pi** | **Standby Backup Only** | Emergency failover only if Codex or Claude Code is unavailable. Not assigned primary work packages. | Inherits the boundary of whichever role it temporarily covers. |

### 1.2 Standard Work-Package Flow

```text
  Pure-Code Lane (Claude Code):
  [Antigravity] ──(Sanitized Self-Contained Spec)──▶ [Claude Code] ──▶ [Codex Security Audit] ──▶ [Antigravity Merge]

  Security / Boundary Lane (Codex):
  [Antigravity] ──(Contract + Threat Spec)─────────▶ [Codex Build] ──▶ [Fresh Codex Audit + Agy] ─▶ [Antigravity Merge]
```

### 1.3 Mandatory Sanitization Checklist Before Dispatching Any Ticket to Claude Code
Before handing a brief in `docs/deification/tickets/clean-room/` to Claude Code, Antigravity MUST verify:
- [ ] **Self-contained:** Does NOT instruct Claude Code to read `01-ARCHITECTURE.md`, `03-PIPELINE-ROADMAP.md`, or `04-SECURITY-AUDIT-GATES.md`.
- [ ] **Zero domain/intent leakage:** No mention of pentesting, security research, commercial targets, VPS topology, Host Broker auth flows, or operator identity.
- [ ] **Zero real data:** Only synthetic fixtures, generic placeholder names (`example.invalid`, `usr_test_1`, `ws_demo_1`), and pure technical interfaces.
- [ ] **Strict file fence:** Explicitly lists allowed files and forbidden paths (`broker/`, `deploy/`, `docs/deification/`, secrets/auth modules).

---

## 2. Phased Vertical Milestones (M0 → M4)

### Milestone 0 — Repo Baseline & Clean Branch Setup
| WP | Title | Primary | Gate / Audit | Scope & Output |
| :--- | :--- | :--- | :--- | :--- |
| **WP-00** | Fork integration branch & lean test harness | **Antigravity** | Antigravity | Cut `deify/main`; lock canonical blueprint & contracts; add `scripts/deify_check.sh` and baseline tests. |

---

### Milestone 1 — Amputation, 4-Wire LLM Core & Rootless Container
| WP | Title | Primary | Lane | Scope | Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **WP-01** | Surface & bloat amputation + slim admin CLI | **Claude Code** | `CLEAN-ROOM` | Pure structural deletion of unused frontends/tools/platforms and slimming `hermes_cli/main.py` per self-contained ticket `tickets/clean-room/WP-01-amputation.md`. | Antigravity + Codex spot-check |
| **WP-02** | 4-Wire LLM Adapter Library & Failover Router | **Claude Code** | `CLEAN-ROOM` | Pure Python library `core/llm/` implementing 4 wire protocols (`openai_chat`, `openai_responses`, `anthropic`, `gemini`), ordered failover groups, and pluggable encrypted store interface (no live keys). | **Codex `G-SEC-1`** |
| **WP-03** | Built-in ~14-Tool Consolidation & Audio Interfaces | **Claude Code** | `CLEAN-ROOM` | Consolidate `toolsets.py` to core tools + clean `ASRProvider`/`TTSProvider` ABCs + stub client interface for external host RPC; remove legacy regex files while preserving subprocess env allowlisting. | **Codex `G-SEC-2`** |
| **WP-04** | Multi-stage Rootless `Dockerfile`, Compose & Egress Rules | **Codex** | `SECURITY` | Hardened multi-stage `deploy/Dockerfile` (pinned SQLite + Chromium, non-root, read-only rootfs, zero compilers/docker-cli), `deploy/compose.yaml` with optional SearXNG/ASR/TTS/Caddy profiles, and metadata/host-loopback egress block rules. | **Codex `G-CONT-1`** + Antigravity |

---

### Milestone 2 — Go Host Broker, Multi-User RBAC & Project Workspaces
| WP | Title | Primary | Lane | Scope | Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **WP-05** | Go VPS Host Broker Core (`broker/`) | **Codex** | `SECURITY` | Static Go binary per **Contract A**: Unix-socket NDJSON JSON-RPC 2.0, `SO_PEERCRED`, `/etc/agent-broker/policy.yaml`, Tier 0 & Tier 1 ops, fail-closed Tier 2 stub, hash-chained `audit.jsonl`, `deploy/agent-broker.service`. | **Codex `G-BRK-1`** (fresh adversarial pass) + Antigravity |
| **WP-06** | Go Broker Tier 2 WebAuthn/TOTP + `vps_control` Client | **Codex** | `SECURITY` | Host-verified Passkey/TOTP `/broker-auth/approve` endpoint bound to `SHA256(canonical_json(method, params))` + Python `vps_control` client + RBAC check. | **Codex `G-BRK-2`** (simulated container RCE) + Antigravity |
| **WP-07** | SQLite Workspace, Session, RBAC & Usage Repository | **Claude Code** | `CLEAN-ROOM` | Pure Python SQLite WAL schema & repository layer (`users`, `workspaces`, `workspace_members`, `sessions`, `messages`, `usage_ledger`, `audit_events`), serialized turn lock, export `.tar.gz`, and wipe helpers against synthetic temp DBs. | **Codex `G-RBAC-1`** |
| **WP-08** | Hardened FastAPI REST/WS/Auth/Audio Server | **Codex** | `SECURITY` | Wire **Contract D.1** with WebAuthn/TOTP session cookies, CSRF origin guards, one-use WS tickets, RBAC enforcement on every route, and server-side `/api/audio/*` relay. | **Codex `G-API-1`** + Antigravity |

---

### Milestone 3 — Hybrid Cordis Plugin Kernel & Sandboxed Creator Mode
| WP | Title | Primary | Lane | Scope | Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **WP-09** | Unified Cordis `apply(ctx)` Service Bus Library | **Claude Code** | `CLEAN-ROOM` | Pure Python reversible `PluginContext` (`apply(ctx)`, atomic disposers, `ctx.inject(...)` DI, `plugin.yaml` schema parser) replacing Hermes's 6 legacy loaders. | Antigravity |
| **WP-10** | Hardened Out-of-Process `PluginHost` + Legacy Adapter | **Codex** | `SECURITY` | Evolve `hermes_cli/plugin_host*.py` into capability-enforcing `core/kernel/host.py` (forced `tier: isolated`, env scrubbing, parent-side permission checks, crash budgets) + isolated legacy Hermes adapter. | **Codex `G-PLG-1`** + Antigravity |
| **WP-11** | Creator Mode Ephemeral Test Sandbox & Promotion Gate | **Codex** | `SECURITY` | Build **Contract B.5**: `.staging/` isolation, throwaway test-sandbox runner (`network: none`, `secrets: []`, `256 MB`, `15s`), automated `apply`/`dispose` verifier, and strict escalation gate for Owner-authorized auto-approve. | **Codex `G-PLG-2`** + Antigravity |
| **WP-12** | Reference Optional Plugins (MCP, Remote-SSH, Telegram) | **Claude Code** | `CLEAN-ROOM` | Pure plugin extractions onto the new `apply(ctx)` SDK (`plugins/mcp-client`, `plugins/remote-ssh`, `plugins/channel-telegram`) with mock unit tests. | Antigravity + Codex permission manifest review |

---

### Milestone 4 — Clean-Slate React PWA, Sandboxed Plugin UI & VPS Deploy Pack
| WP | Title | Primary | Lane | Scope | Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **WP-13** | Clean-Slate React + TS + Vite + Tailwind PWA Shell | **Claude Code** | `CLEAN-ROOM` | Pure frontend SPA/PWA (`frontend/`): auth screens, workspace switcher, real-time room chat + `@agent` mentions + voice recorder UI, all developed against typed OpenAPI/WS mocks. | Antigravity |
| **WP-14** | Control-Plane UI Views (Providers, Plugins, Files, Usage, Approvals UI) | **Claude Code** | `CLEAN-ROOM` | Pure React views for model endpoint/failover switcher, plugin list/manifest viewer, workspace file browser, usage charts, and approval dialog component (wired to Codex-audited auth endpoints). | **Codex `G-UI-1`** |
| **WP-15** | Declarative JSON-UI Renderer & Sandboxed Iframe Component | **Claude Code** | `CLEAN-ROOM` | Pure React `frontend/src/plugin-bridge/`: safe declarative block renderer + `sandbox="allow-scripts"` iframe wrapper with typed `postMessage` bridge (strict CSP locked by Codex). | **Codex `G-UI-2`** (adversarial XSS/iframe escape) |
| **WP-16** | Hardened VPS Deployment Pack & Full E2E Audit | **Codex + Antigravity** | `SECURITY` | Final `deploy/Caddyfile` (TLS, `/broker-auth/*` split routing, headers, rate limits), optional Tailscale override, `deploy/install-broker.sh`, and full `TB-1`..`TB-6` release sweep. | **Codex Final Release Audit** |

---

## 3. Parallel Dependency Graph

```text
  WP-00 (Antigravity Baseline)
    │
    ├──▶ [Claude Code Clean-Room] WP-01 ──▶ WP-02 ──▶ WP-03 ──┐
    │                                                         ├──▶ [Codex] WP-04 (Rootless Container)
    ├──▶ [Codex Security Lane]    WP-05 ──▶ WP-06 ────────────┤ (M2 Security Core)
    │                                                         │
    └──▶ [Claude Code Clean-Room] WP-07 ──▶ [Codex] WP-08 ────┤
                                                │             │
                                                ├──▶ [Claude] WP-09 ──▶ [Codex] WP-10 ──▶ [Codex] WP-11 ──▶ [Claude] WP-12
                                                │
                                                └──▶ [Claude] WP-13 ──▶ WP-14 ──▶ WP-15 ──▶ [Codex + Agy] WP-16
```

> **Wave 1 Parallel Launch (Zero File Overlap):**
> - **Claude Code** starts `WP-01` using ONLY `docs/deification/tickets/clean-room/WP-01-amputation.md` (zero exposure to other architecture docs).
> - **Codex** starts `WP-05` (`broker/`) in parallel using `docs/deification/tickets/WP-05-go-broker-core.md` + `02-CONTRACTS.md` + `04-SECURITY-AUDIT-GATES.md`.
