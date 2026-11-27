# Deification — Master Architecture Blueprint (v1)

> **Status:** Approved v1 Baseline  
> **Role:** Canonical architecture reference for Antigravity (Architect/Integrator) and Codex (Security Implementation & Approval Gate). **Do NOT hand this file to Claude Code** — Claude Code receives only sanitized, self-contained pure-code tickets under `docs/deification/tickets/clean-room/`.  
> **Origin:** Amputation fork of `hermes-agent` transformed into a hardened, rootless-containerized, team-collaborative VPS agent with a clean-slate Web/PWA frontend, a Go VPS Host Broker, and a hybrid Cordis-style (`deepseek-harness`) plugin kernel.

---

## 1. Mission, Doctrine & Non-Goals

### 1.1 Product Mission
Build a fast, lean, security-hardened, highly customizable **"get shit done" VPS agent** deployed inside a **rootless container** with:
- A **standalone, lightweight Web/PWA** built for both solo operators and **human-machine team collaboration**.
- **Controlled VPS host management** through a tiny, auditable, host-side **Go Host Broker** with host-verified cryptographic Tier 2 approvals.
- A **minimal, sharp built-in core** (~14 tools + 4 native LLM wire styles) where **all future capabilities and community integrations live as plugins**.

### 1.2 The Security vs. Operator-Freedom Doctrine
This platform is built for **authorized network security research (vulnerability hunting, penetration testing), software development, and commercial automation**.

1. **Maximum self-defense for the agent, its secrets, and the VPS host:**
   - Security is enforced at **real OS, container, network, and cryptographic boundaries** (rootless container, immutable runtime, egress blocking of cloud metadata/host loopback, out-of-process plugin isolation, host-verified WebAuthn/TOTP approvals for Tier 2 host ops, sandboxed plugin iframes).
   - Never rely on fragile regex shell-command blacklists to simulate sandboxing.
2. **Zero artificial harness nanny/refusal middleware:**
   - The agent harness MUST NOT inject moralizing refusal layers or block legitimate security tooling (`nmap`, `nuclei`, `curl`, packet/web inspection, fuzzers, custom scripts) when executed by an authorized operator inside their workspace/container scope.
   - Any model-level behavior belongs solely to the chosen LLM; the harness enforces **operator trust boundaries, RBAC, workspace isolation, and VPS self-protection**—not censorship of authorized operator work.
3. **Privacy-first by construction:**
   - Upstream API keys (LLM, search, ASR, TTS, plugins) never leave the container/server to reach the browser.
   - Local-first optional sidecars (SearXNG, future SOTA local ASR/TTS) are first-class citizens via clean provider interfaces.

### 1.3 Non-Goals (v1)
- No Electron desktop shell, no Ink TUI / PTY web wrapper, no ACP IDE server.
- No 25+ bundled chat platform adapters in core (Telegram, Discord, Slack, Matrix, etc. are optional plugins).
- No separate LLM proxy/gateway sidecar (handled natively by the 4-wire core + CC-Switch-style Web UI control plane).
- No multi-`HERMES_HOME` profile multiplexing (replaced by clean single-container multi-user RBAC + Project/Engagement Workspaces).

---

## 2. System Topology & Trust Boundaries

```text
  [ Team & Owner Browsers / Mobile PWA ]
                   │ HTTPS / WSS (WebAuthn Passkey + TOTP)
                   ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Reverse Proxy (Caddy — public HTTPS primary; Tailscale optional)    │
  └────────────────┬──────────────────────────────────┬─────────────────┘
                   │ App REST / WS / Audio Relay      │ Direct Host-Verified
                   ▼                                  │ Tier 2 Challenge
  ┌────────────────────────────────────────────────┐  │ (Unforgeable even by
  │ Rootless Container (Podman / Rootless Docker)  │  │  full container RCE)
  │ • read-only rootfs · cap-drop=ALL              │  │
  │ • no-new-privileges · unprivileged UID         │  │
  │ • egress blocks 169.254.169.254 & host loopback│  │
  │                                                │  │
  │  ┌──────────────────────────────────────────┐  │  │
  │  │ Lean Python Core Runtime                 │  │  │
  │  │ • Turn loop, prompt caching, compression │  │  │
  │  │ • 4-Wire LLM Core + Web UI Switcher      │  │  │
  │  │   (OpenAI Chat, Responses, Anthropic,    │  │  │
  │  │    Gemini) + optional Provider Plugins   │  │  │
  │  │ • ~14 Built-in Tools                     │  │  │
  │  │ • Native RBAC + Engagement Workspaces    │  │  │
  │  │ • SQLite WAL + Usage/Cost Ledger         │  │  │
  │  └────────────────────┬─────────────────────┘  │  │
  │                       ▼                        │  │
  │  ┌──────────────────────────────────────────┐  │  │
  │  │ Hybrid Cordis Plugin Kernel (apply(ctx)) │  │  │
  │  │ • Trusted/Builtin: reversible in-kernel  │  │  │
  │  │ • Community/Agent: out-of-process        │  │  │
  │  │   permissioned PluginHost                │  │  │
  │  │ • Creator Mode: ephemeral Test Sandbox   │  │  │
  │  └──────────────────────────────────────────┘  │  │
  └───────────┬──────────────────────────┬─────────┘  │
              │ Internal Compose Net     │ Mounted    │
              ▼                          │ Unix Sock  ▼
  ┌─────────────────────────┐  ┌────────────────────────────────────────┐
  │ Optional Local Sidecars │  │ Go Static Host Broker (systemd, host)  │
  │ • SearXNG (web search)  │  │ • Tier 0: read metrics/logs/status     │
  │ • Local ASR / TTS (TBD) │  │ • Tier 1: allowlisted systemd units,   │
  │ • Optional Local LLM    │  │   label-scoped containers, curated ops │
  └─────────────────────────┘  │ • Tier 2: privileged host actions      │
                               │   (host-verified Passkey/TOTP + audit) │
                               └────────────────────────────────────────┘
```

### Trust Boundaries (Audited by Codex Security Gate)
- **TB-1 (Internet → Caddy → App):** TLS termination, rate limiting, WebAuthn/Passkey + TOTP authentication, HttpOnly SameSite cookies, one-use WebSocket tickets.
- **TB-2 (Browser Main Frame → Plugin UI Widgets):** Strict CSP; third-party/Creator-Mode widgets run strictly via declarative JSON-UI schemas or `sandbox="allow-scripts"` iframes with typed `postMessage` bridges—never in the main auth DOM.
- **TB-3 (Rootless Container → Bare VPS Host):** Single mounted Unix socket (`/run/agent-broker/broker.sock`). Zero Docker/Podman socket, zero host `/` mount, zero host SSH keys. Tier 2 challenges are verified directly by the Go Host Broker so even full container RCE cannot forge approval.
- **TB-4 (Agent Core → Community / Agent-Authored Plugins):** Separate OS process (`PluginHost`) with scrubbed env, declarative capability manifest (`plugin.yaml`), and mandatory ephemeral test-sandbox verification before live promotion.
- **TB-5 (Workspace A ↔ Workspace B / User A ↔ User B):** Separate filesystem roots, memory namespaces, browser profiles/cookies, RBAC enforcement, and per-user/workspace usage attribution.
- **TB-6 (Container Egress → Cloud Metadata / Host Loopback):** Container network policy blocks `169.254.169.254/32`, link-local metadata endpoints, and VPS host private admin ports while allowing authorized operator network targets.

---

## 3. Lean Built-in Core (~14 Tools + 4-Wire LLM Core)

### 3.1 Built-in Core Tool Surface
Prompt caching and tool-selection accuracy are protected by keeping the default core surface sharp and minimal:

| Group | Built-in Tools | Notes |
| :--- | :--- | :--- |
| **Shell & Process** | `terminal`, `process_manage` | Executes inside rootless container scoped to active workspace root; clean env stripping (secrets never leaked to subprocesses unless explicitly scoped). |
| **Files** | `read_file`, `write_file`, `patch`, `search_files` | Workspace-scoped; retains PDF/document extraction (`firecrawl-anydoc`). |
| **Browser** | `browser_exec` (+ minimal CDP dialog/control helper) | Headless Chromium (or Lightpanda) over CDP; isolated `user_data_dir` per Project/Engagement Workspace. |
| **Web Search** | `web_search`, `web_extract` | Pluggable search providers (SearXNG sidecar default / Brave / DDGS / Exa / Tavily). |
| **Vision** | `vision_analyze` | Native multimodal embeds with `vision_tools_history_budget.py` byte caps. |
| **Voice (Audio)** | `tts_speak`, `asr_transcribe` | Clean provider interfaces (`TTSProvider` / `ASRProvider`) + server-side `/api/audio/*` browser relay; SOTA local sidecars selected & plugged in cleanly without touching core. |
| **Memory & History** | `memory`, `session_search` | Workspace-scoped persistent memory + SQLite FTS5 history search (no cross-workspace leaks). |
| **Automation & Subagents** | `cronjob_manage`, `delegate_task` | Always-on VPS scheduling + isolated child subagent workers (inheriting workspace & RBAC scope). |
| **VPS Control** | `vps_control` | Typed RPC client to Go Host Broker over Unix socket; enforces RBAC (`Owner` for Tier 1/2) and triggers live Tier 2 host-verified approval flows. |

> **Everything else is a plugin:** Chat channels (Telegram, Discord, Slack, Matrix, Email), MCP client bridge, multi-VPS remote SSH (`tools/environments/ssh.py` migrated out), security scanner wrappers (`nmap`, `nuclei`, Burp/ZAP bridges), Git/SaaS connectors, Kanban/ticketing, image/video generation.

### 3.2 Slim 4-Wire LLM Core + CC-Switch Control Plane
Replace Hermes's scattered vendor adapters and auxiliary fallbacks with **four clean native wire adapters** plus a **Web UI Provider Control Plane** (inspired by `cc-switch`):
1. `openai_chat` — OpenAI Chat Completions compatible (OpenAI, DeepSeek, OpenRouter, Groq, Ollama, vLLM, custom relays).
2. `openai_responses` — OpenAI Responses API native (reasoning/stateful models).
3. `anthropic` — Anthropic Messages API native (prompt caching breakpoints + extended thinking replay).
4. `gemini` — Google Gemini native API (multimodal + context caching).

**Web UI Control Plane features (zero manual YAML editing):**
- Add, test, enable/disable, and one-click switch endpoints & models per workspace or task role (`main`, `subagent`, `compression`, `vision`).
- Ordered **failover groups** (automatic fallback on 429/5xx/quota exhaustion).
- Encrypted-at-rest credential store inside the server (never exposed to browser or shell subprocesses).
- Exotic cloud/OAuth providers (AWS Bedrock, Azure AD Foundry, Vertex IAM, custom subscription bridges) install cleanly as **Model Provider Plugins**.

---

## 4. Hermes Amputation Cut-List (Grounded in Repo Tree)

This fork is an **amputation fork**: keep Hermes's hard-won runtime engine, aggressively delete unused surfaces and bloat, and preserve clean seams for selective upstream cherry-picks.

### 4.1 DELETE (Whole Directories & Surface Stacks)
| Path in Repo | Reason for Removal |
| :--- | :--- |
| `apps/` (64 MB) | Electron desktop shell & bootstrap installer; replaced by clean-slate React PWA in `frontend/`. |
| `web/` (3.6 MB) | xterm.js PTY wrapper around TUI; replaced by clean-slate React PWA. |
| `ui-tui/`, `tui_gateway/` (8.8 MB) | Ink terminal UI & TUI RPC daemon; not needed for VPS Web/PWA architecture. |
| `acp_adapter/` | Editor ACP server; can live out-of-tree if ever wanted. |
| `locales/` (7.1 MB) | Multi-language desktop/TUI translation bundles; unnecessary core bloat for v1. |
| `plugin-catalog/` (12 MB) | Upstream catalog registry; replaced by decentralized repo/manifest install (`plugin add <repo>`) + local trust list. |
| `optional-skills/`, `optional-mcps/` | Bloated bundled extras; users/teams install only what they need. |
| `website/`, `contributors/` | Upstream marketing/docs site (43 MB); keep lean fork docs in `docs/`. |
| `plugins/platforms/*` (all 26 dirs) | Evict all bundled chat channels out of core; re-introduce desired ones (e.g., Telegram) as standalone plugins. |
| `plugins/model-providers/*` (39 dirs) | Replaced by 4-wire core + CC-Switch UI presets; exotic auth providers become optional plugins. |
| `plugins/kanban/`, `plugins/google_meet/`, `plugins/hermes-achievements/`, `plugins/teams_pipeline/`, `plugins/disk-cleanup/`, `plugins/computer_use/`, `plugins/image_gen/`, `plugins/video_gen/`, `plugins/security-guidance/` | Non-core features, third-party tie-ins, or laptop nanny patterns. |
| `gateway/kanban_watchers*.py`, `tools/kanban_tools*.py`, `tools/computer_use*`, `tools/bot_desktop/`, `tools/bot_mode_*`, `tools/desktop_ui.py`, `tools/*_preview_tool.py`, `tools/tour_tool.py`, `tools/tip_tool.py`, `tools/discord_tool.py`, `tools/feishu_*`, `tools/image_generation_*`, `tools/video_generation_tool.py`, `tools/xai_*`, `tools/x_search_tool.py`, `tools/connectors/` | Dead tools/surfaces removed from core. |
| `tools/environments/daytona.py`, `modal.py`, `managed_modal.py`, `vercel_sandbox.py`, `docker.py` | Cloud sandbox bloat & direct container socket backend (VPS container management routes through Go Host Broker). |
| `tools/approval_*.py` (27 regex files), `tools/url_safety.py` (replace with container egress + configurable target policy) | Replace fragile laptop command-regex heuristics with OS/container isolation + Host Broker Tier 0/1/2 policy. |
| `cli.py`, `hermes_cli/cli_*_mixin.py` (REPL/curses/TUI mixins) | Replace bloated interactive REPL with a minimal admin/ops CLI (`serve`, `user`, `plugin`, `backup`, `doctor`). |

### 4.2 EVICT TO FIRST-PARTY OPTIONAL PLUGINS
- `tools/mcp_*.py` → `plugins/mcp-client` (optional plugin on Cordis bus)
- `tools/environments/ssh.py` → `plugins/remote-ssh` (for controlling *other* remote VPS nodes)
- Selected `plugins/platforms/telegram` (or Discord/Matrix) → standalone optional channel plugins

### 4.3 KEEP & REFACTOR (The Proven Engine)
| Subsystem | Keep / Evolve |
| :--- | :--- |
| `run_agent.py` + `agent/turn_*.py` | Retain core turn loop, tool round validation, streaming, retry/recovery, prompt caching (`prompt_cache_*.py`), context compression (`context_compressor*.py`). Strip multi-profile gymnastics and legacy vendor branches. |
| `persistence/` (SQLite WAL) | Retain battle-tested SQLite WAL layer, `persistence/conversation/usage.py`, FTS5 session search. Extend schema with `users`, `workspaces`, `workspace_members`, `audit_log`, `approvals`, and `user_id`/`workspace_id` attribution; remove multi-profile store placement complexity. |
| `tools/registry.py`, `tools/file_*`, `tools/terminal_tool*`, `tools/process_registry*`, `tools/browser_*`, `tools/web_tools*`, `tools/vision_tools*`, `tools/memory_tool*`, `tools/cronjob_tools.py`, `tools/delegate_tool*` | Keep core mechanics; trim to ~14 tools; bind workspace root & RBAC context cleanly; unify `tts_speak` and `asr_transcribe` behind clean provider interfaces. |
| `hermes_cli/plugin_host.py`, `plugin_host_child.py`, `plugin_host_wire.py` | Evolve into the **Untrusted / Sandboxed Tier** of the new Cordis-style `apply(ctx)` kernel and the **Creator Mode ephemeral test sandbox**. |
| `cron/` | Retain scheduler engine, scoped to Project/Engagement Workspaces and RBAC ownership. |
| `Dockerfile` (multi-stage rewrite) | Retain pinned SQLite WAL-fix build + pinned headless Chromium; drop build toolchains (`gcc`/`g++`/`make`/`cmake`) from final runtime stage; drop `docker-cli` and Xfce/VNC desktop; harden for rootless read-only execution. |

---

## 5. Target Repository Layout

```text
.
├── docs/deification/           # Master blueprint, contracts, roadmap, security audit gates
├── broker/                     # Go single static binary — VPS Host Broker daemon (systemd)
│   ├── cmd/agent-broker/
│   ├── internal/rpc/           # Unix socket JSON-RPC server + peer-cred checks
│   ├── internal/policy/        # Tier 0 / Tier 1 / Tier 2 allowlist & policy engine
│   ├── internal/auth/          # Host-side WebAuthn/Passkey + TOTP verifier
│   ├── internal/ops/           # Metrics, systemd, label-scoped Podman/Docker, gated exec
│   └── internal/audit/         # Append-only hash-chained audit log
├── core/ (or slimmed agent/ + persistence/ + tools/ + kernel/)
│   ├── kernel/                 # Hybrid Cordis reversible apply(ctx) service bus + PluginHost + Sandbox
│   ├── llm/                    # 4-wire LLM adapters + CC-Switch endpoint/failover store
│   ├── server/                 # Clean FastAPI REST + WS + /api/audio/* + RBAC + Workspace API
│   ├── agent/                  # Slimmed Hermes turn loop, prompt cache, compression
│   ├── persistence/            # SQLite WAL + Users/RBAC/Workspaces/Usage/Audit
│   └── tools/                  # ~14 built-in core tools (including vps_control client)
├── frontend/                   # Clean-slate React + TS + Vite + Tailwind PWA
│   ├── src/features/           # chat, voice, workspaces, approvals, vps, plugins, providers, usage
│   └── src/plugin-bridge/      # Declarative JSON-UI renderer + sandboxed iframe postMessage host
├── deploy/                     # Hardened multi-stage rootless Dockerfile, compose.yaml,
│                               # Caddyfile, systemd broker unit, egress firewall rules
└── tests/                      # Unit, integration, contract, and Codex security invariant tests
```

---

## 6. Deployment Profile (4–8 GB CPU VPS)

- **Core Container:** Python 3.12+/3.14 slim runtime + pinned SQLite + headless Chromium (or Lightpanda) + compiled PWA static bundle served via FastAPI behind Caddy. Target idle RAM: ~250–450 MB (+ Chromium on demand).
- **Host Process:** Go `agent-broker` static binary (~10 MB RAM) managed by `systemd`, listening solely on `/run/agent-broker/broker.sock` (mode `0660`, container UID/GID only) + optional local approval endpoint bound behind Caddy for Tier 2 WebAuthn/TOTP verification.
- **Optional Rootless Compose Sidecars (Profile-gated):**
  - `searxng` (private local web search)
  - `asr` (pluggable SOTA local ASR sidecar — TBD)
  - `tts` (pluggable SOTA local TTS sidecar — TBD)
  - `caddy` (public HTTPS reverse proxy with automatic TLS + security headers + rate limits)
