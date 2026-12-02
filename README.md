# Deified Hermes

> **A lean, hardened, rootless-containerized multi-user VPS AI agent fork of [Hermes Agent](https://github.com/NousResearch/hermes-agent).**

Deified Hermes strips away multi-platform desktop/TUI/chat-bridge bloat (`-2.25M+` lines removed from upstream) and rebuilds the control plane around a single hardened spine: a rootless read-only container runtime, an out-of-container static Go VPS Host Broker with unforgeable dual-origin WebAuthn/TOTP approvals, a 4-wire LLM core with encrypted credential storage, a clean-slate React 19 PWA, and an out-of-process isolated plugin kernel with Gated Creator Mode.

---

## Core Design Principles

1. **Real OS, Container, Network & Cryptographic Self-Defense (`TB-1`–`TB-6`):**
   - Rootless `UID 10001` runtime, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, zero compilers/SUID/`docker-cli`, immutable `/opt/agent`.
   - **Dual-Origin Browser Isolation:** `https://agent.<domain>` serves the containerized PWA (`404` on `/broker-auth/*`), while `https://approve.<domain>` serves **exclusively** the bare-host Go Broker's Tier 2 WebAuthn/TOTP approval socket (`zero` container bytes). Even full container RCE cannot forge a Tier 2 host approval.
   - **Host Egress Self-Defense:** Blocks cloud metadata (`169.254.169.254/32`, `169.254.0.0/16`, `100.100.100.200/32`, `fd00:ec2::254/128`, `fe80::/10`) and host admin ports from the container bridge.
2. **Zero Operator Censorship:**
   - Security boundaries protect the VPS host, credentials, and tenant workspaces—never artificial regex nanny/refusal middleware. Authorized security research (`nmap`, `nuclei`, `curl`, fuzzers), software engineering, and commercial workflows run freely inside workspaces.
3. **Narrow Core, Isolated Extensions:**
   - Core stays small (~14 sharp built-in tools, FD-anchored workspace file I/O, scrubbed subprocess envs).
   - Third-party and agent-authored plugins run out-of-process (`tier: isolated`) with manifest-scoped secrets, parent-enforced capability checks, and deterministic `dispose()` cleanup.

---

## Architecture Overview

```text
Internet / Tailnet
   ├── https://agent.<domain>    ──▶ Caddy ──▶ Rootless Agent Container (UID 10001, read_only)
   │                                            ├── core/server/   FastAPI REST + Ticketed WS + React PWA
   │                                            ├── core/llm/      4-wire LLM adapters + Fernet SQLite store + failover
   │                                            ├── core/storage/  SQLite >= 3.51.3 WAL, RBAC, workspaces, FTS5 wipe
   │                                            ├── core/kernel/   Cordis apply(ctx) bus + isolated PluginHost + Creator Mode
   │                                            └── tools/         Local terminal, FD-jailed files, browser, audio, vps_control
   │                                                  │
   │                                                  │ Unix socket (/run/agent-broker/broker.sock, SO_PEERCRED)
   │                                                  ▼
   └── https://approve.<domain>  ──▶ Caddy ──▶ Bare-Host Go Broker (/usr/local/sbin/agent-broker, systemd)
                                                ├── Tier 0: Read-only metrics/status/logs/audit
                                                ├── Tier 1: Host-signed allowlisted unit/container/proxy ops
                                                └── Tier 2: Action-hash-bound WebAuthn/TOTP host execution
```

---

## Key Capabilities

- **4-Wire LLM Core (`core/llm/`):** Native wire adapters for OpenAI Chat Completions, OpenAI Responses, Anthropic Messages (preserving prompt-cache breakpoints and signed thinking blocks), and Gemini GenerateContent, backed by Fernet-encrypted SQLite endpoint storage and automatic failover routing.
- **Multi-User Workspaces & RBAC (`core/storage/`):** Owner / Member / Viewer roles, private & shared project workspaces, multi-human live chat rooms (`@agent` mode, presence, turn locks), FTS5 `'secure-delete'` + WAL-truncated workspace wipes, and HMAC-signed workspace exports.
- **Hardened FastAPI Server & React 19 PWA (`core/server/`, `frontend/`):** Passkey (WebAuthn ES256) + TOTP login, `HttpOnly` `SameSite=Strict` cookies (zero tokens in Web Storage), CSRF `Origin` checks, single-use 30s WebSocket tickets, server-side `/api/audio/*` ASR/TTS relay, CC-Switch provider manager, file browser, VPS control & Tier 2 approval handoff, and plugin management UI.
- **Isolated Plugin Ecosystem & Gated Creator Mode (`core/kernel/`, `plugins/`):**
  - Out-of-process `PluginHost` (`bwrap` + `libseccomp` on bare hosts; explicit `container_subprocess` mode inside nested `cap_drop: [ALL]` containers).
  - Throwaway Creator Mode test sandbox (`256 MiB`, `15s`, zero network/secrets/broker), SHA-256 TOCTOU tree-hash freeze, and hard escalation locks under Owner auto-approve.
  - Zero-XSS declarative JSON-UI renderer + `sandbox="allow-scripts"` opaque-origin iframe bridge.
  - Reference isolated plugins: `plugins/mcp-client`, `plugins/remote-ssh`, `plugins/channel-telegram`.
- **Static Go VPS Host Broker (`broker/`):** Zero-dependency `CGO_ENABLED=0` Linux binary enforcing `SO_PEERCRED`, host-signed principal tokens, hash-chained audit logging (`/var/log/agent-broker/audit.jsonl`), and dedicated-origin Tier 2 approvals.

---

## Quick VPS Deployment

See the full step-by-step runbook in **[deploy/README.md](deploy/README.md)**.

```bash
# 1. Clone the deify/main branch on your Linux VPS
git clone --branch deify/main --single-branch https://github.com/establishmyass/hermes-agent.git deified-hermes
cd deified-hermes

# 2. Install the bare-host Go Broker & apply egress self-defense firewall
sudo ./deploy/install-broker.sh
sudo ./deploy/egress-firewall.sh --apply

# 3. Configure two distinct HTTPS domains (AGENT_DOMAIN & APPROVE_DOMAIN)
cp deploy/.env.example deploy/.env && chmod 0600 deploy/.env
# Edit deploy/.env, then launch:
docker compose -f deploy/compose.yaml --env-file deploy/.env --profile public up -d --build

# 4. Bootstrap initial Owner user and run live hardening verification
docker compose -f deploy/compose.yaml exec agent \
  /opt/venv/bin/python -m hermes_cli.main user create --username owner --role owner
./deploy/verify-container-hardening.sh deified-hermes-agent-1 \
  --agent-origin https://agent.example.com \
  --approve-origin https://approve.example.com
```

Optional Compose profiles: `--profile searxng` (private search), `--profile local-voice` (local CPU ASR/TTS sidecars), or `-f deploy/compose.tailscale.yaml` (zero public ports over Tailscale).

---

## Repository Map

| Path | Role |
| :--- | :--- |
| `core/llm/` | 4-wire LLM adapters, Fernet-encrypted endpoint store, failover router |
| `core/storage/` | Multi-user RBAC, workspaces, sessions, usage ledger, FTS5 wipe, signed exports |
| `core/kernel/` | Cordis `apply(ctx)` bus, isolated `PluginHost`, Creator Mode staging & sandbox runner |
| `core/server/` | Hardened FastAPI REST/WS server, WebAuthn/TOTP auth, audio relay, SPA hosting |
| `core/vps_client.py` | Unix-socket JSON-RPC client for the host broker |
| `broker/` | Static Go VPS Host Broker (Tier 0/1/2 policy, WebAuthn/TOTP, hash-chained audit) |
| `frontend/` | Clean-slate React 19 + TypeScript + Vite + Tailwind v4 PWA & zero-XSS plugin UI bridge |
| `plugins/` | Isolated reference plugins (`mcp-client`, `remote-ssh`, `channel-telegram`) |
| `deploy/` | Hardened multi-stage `Dockerfile`, Compose profiles, dual-origin `Caddyfile`, firewall & broker installer |
| `docs/deification/` | Architecture blueprint, subsystem contracts, roadmap, and security gates |
| `tests/deification/` | End-to-end Python & contract verification suites |

---

## Local Verification Suite

Run the full multi-stack check (privacy hygiene, Python tests, Go broker `-race` tests, and React TypeScript + Vitest checks):

```bash
./scripts/deify_check.sh --all
```

---

## Attribution & License

Forked from [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent) (upstream `main` preserved cleanly for selective agent-loop cherry-picks). Licensed under the **MIT License** — see [LICENSE](LICENSE).
