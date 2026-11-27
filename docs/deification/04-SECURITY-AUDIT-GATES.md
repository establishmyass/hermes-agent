# Deification — Codex Security Gate & Adversarial Audit Playbook (v1)

> **Audience:** Codex (Security Approval Gate) and Antigravity (Integrator).  
> **Rule:** No work package with a Codex Gate merges into `deify/main` until every invariant below has a passing automated test or documented adversarial verification report signed `SECURITY-APPROVED`.

---

## 0. Security Audit Principle (Non-Negotiable)
Verify **TWO** simultaneous properties on every review:
1. **Hard Self-Defense & Privacy:** Protect the bare VPS host, owner credentials, upstream API keys, other users/workspaces, and browser auth sessions at real OS, container, network, and cryptographic boundaries.
2. **Zero Operator Censorship:** Do NOT require or accept artificial command-regex blocks or nanny refusal middleware that impede authorized network security testing, vulnerability research, development, or commercial operations inside a workspace. If a test blocks `169.254.169.254` (cloud metadata self-defense), PASS; if a test tries to block `nmap`/`nuclei`/`curl` against external authorized targets, REJECT as scope violation.

---

## 1. Gate Checklists by Milestone

### `G-SEC-1` — LLM Credentials & Wire Security (WP-02)
- [ ] Provider API keys are encrypted at rest with a host-mounted or KMS/master key file (`0600`) outside workspace directories.
- [ ] Zero raw API keys appear in FastAPI responses (`GET /api/providers` returns masked suffixes only), WebSocket frames, SQLite `messages`, error tracebacks, or container stdout logs.
- [ ] Prompt-cache breakpoints and system prompts cannot be mutated by untrusted tool outputs.

### `G-SEC-2` — Tool Containment & Env Scrubbing (WP-03)
- [ ] `terminal` and `process_manage` spawn with an explicit allowlisted environment—never inheriting `LLM_*`, `AUTH_*`, `SESSION_SECRET`, or DB encryption keys from the server process.
- [ ] `read_file`, `write_file`, `patch`, `search_files` canonicalize paths (`os.path.realpath`) and reject `..`, absolute paths outside workspace root, and symlink escapes pointing to `/data/secrets/`, `/run/agent-broker/`, or another workspace.
- [ ] `asr_transcribe` / `tts_speak` validate uploaded audio sizes and media types; remote provider keys stay strictly server-side.
- [ ] Confirm zero legacy regex nanny filters (`approval_*.py`, `security-guidance`) remain blocking authorized operator tools.

### `G-CONT-1` — Rootless Container & Egress Hardening (WP-04)
- [ ] Final image runs as non-root UID (`USER >= 10000`), zero `setuid`/`setgid` binaries, zero compilers (`gcc`/`g++`/`make`) or `docker-cli` in runtime stage.
- [ ] Compose profile enforces `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, bounded `tmpfs` (`/tmp` with `noexec` where compatible or bounded size), and PIDs/RAM limits.
- [ ] **Adversarial Egress Test:** From inside the running container, `curl http://169.254.169.254/latest/meta-data/` and connections to VPS host loopback/private admin ports FAIL CLOSED, while normal outbound HTTPS & operator targets work.
- [ ] Verify `/var/run/docker.sock` and host `/` are NOT mounted anywhere in `compose.yaml`.

### `G-BRK-1` — Go Host Broker Policy & Hardening (WP-05)
- [ ] Broker socket `/run/agent-broker/broker.sock` enforces strict permissions (`0660`, container GID only) and `SO_PEERCRED` verification.
- [ ] Broker policy `/etc/agent-broker/policy.yaml` is never mounted into the container and cannot be altered via any Tier 0/1 RPC method.
- [ ] **Adversarial Injection Tests:**
  - `systemd.restart` rejects unit names with traversal/wildcards/template injection (e.g., `../`, `*`, `@`, whitespace) unless exact-matched in allowlist.
  - `container.*` verifies the container carries label `managed-by=deified-agent` on the host before starting/stopping/restarting (cannot touch unrelated host containers or Caddy/broker itself).
  - Oversized JSON-RPC frames (`> 1 MiB`), slowloris partial reads, and concurrent flood connections terminate cleanly without OOM or deadlock.
- [ ] Hash-chained `/var/log/agent-broker/audit.jsonl` detects tampering/truncation and logs every denied request.

### `G-BRK-2` — Tier 2 Forgery-Resistance Gate (WP-06) — **[CRITICAL]**
- [ ] **Simulated Full Container RCE Attack:** Assume an attacker has full code execution inside the rootless agent container and direct write access to `/run/agent-broker/broker.sock`. Verify the attacker **CANNOT**:
  1. Execute any Tier 2 method (`host.exec`, `host.file_patch`, `firewall.apply`) without a valid host-verified `approval_id`.
  2. Forge an approval by sending synthetic JSON fields (`"approved": true`) over the Unix socket.
  3. Replay a previously used `approval_id` or use an expired `approval_id` (`> 120s`).
  4. Perform a TOCTOU parameter swap (request approval for `ls /var/log`, then submit `rm -rf /` under the same `approval_id` — MUST fail because `approval_id` binds cryptographically to `SHA256(canonical_json(method, params))`).
  5. Reach or brute-force `/broker-auth/approve` without valid WebAuthn assertion / rate-limited TOTP verified against host-only `/etc/agent-broker/owner_credentials.json`.

### `G-RBAC-1` — Multi-User RBAC & Workspace Isolation (WP-07)
- [ ] **Privilege Escalation Tests:**
  - `Viewer` cannot send messages, upload files, or invoke any tool (403 on REST & WS).
  - `Member` cannot call `vps_control` Tier 1/2, install/approve plugins, mutate LLM providers, or read other users' private workspaces.
  - Delegated subagents (`delegate_task`) and `cronjob_manage` inherit the creating user's role + workspace scope and NEVER escalate to `Owner` or escape their workspace.
- [ ] **Cross-Workspace Leakage Tests:**
  - Workspace A's `memory` and `session_search` return zero rows from Workspace B.
  - Workspace A's Chromium `user_data_dir` cookies/localStorage are completely isolated from Workspace B.
  - `DELETE /api/workspaces/{id}?wipe=true` kills live workspace processes/browsers, deletes files + browser profile + SQLite rows, and leaves zero recoverable artifacts in FTS5 indexes.

### `G-API-1` — Auth, Sessions, WS & Audio Relay (WP-08)
- [ ] Session cookies carry `HttpOnly`, `Secure`, `SameSite=Strict`; all state-changing routes verify `Origin`/`Referer` (CSRF defense).
- [ ] WebSocket tickets (`/api/ws/ticket`) are single-use, expire in `<= 30s`, and reject replay.
- [ ] `/api/audio/*` endpoints require valid auth, cap upload payload size, and never reflect upstream ASR/TTS keys in headers or error bodies.

### `G-PLG-1` — Out-of-Process Plugin Host & Capabilities (WP-10)
- [ ] Community and legacy-adapted plugins are FORCED into `tier: isolated` (manifest claiming `tier: kernel` is rejected).
- [ ] Plugin host child process receives ZERO ambient LLM/DB/auth env vars—only secrets explicitly listed in its approved `plugin.yaml`.
- [ ] Calling a `ctx` method outside declared `permissions` (`vps_broker`, `workspace_fs`, `routes`) fails closed with `PermissionDenied` on the parent side (never trusting child-side enforcement alone).
- [ ] Killing or crashing a plugin host child process (`SIGKILL`, OOM, infinite loop) does NOT crash core, returns clean tool errors, and stops crash-looping after the restart budget.
- [ ] Unloading a plugin (`dispose()`) leaves zero dangling tools, hooks, routes, background tasks, or UI slots.

### `G-PLG-2` — Creator Mode Ephemeral Test Sandbox (WP-11)
- [ ] Agent-authored plugin files are written only to `.staging/` and NEVER executed in the main runtime before sandbox completion.
- [ ] Ephemeral test sandbox enforces `network_egress: none`, `secrets: []`, `vps_broker: none`, memory cap (`256 MB`), and wall-clock timeout (`15s`).
- [ ] **Self-Approval Escalation Test:** Even when user-authorized auto-approve is active, any Creator-Mode plugin requesting `secrets`, `vps_broker != none`, `tier: kernel`, `sandboxed_iframe`, or write access outside the active workspace MUST still halt and require explicit Owner confirmation.

### `G-UI-1` & `G-UI-2` — PWA Security & Sandboxed Plugin Iframes (WP-14, WP-15)
- [ ] Caddy + FastAPI emit strict headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, strict `Content-Security-Policy`).
- [ ] Declarative JSON-UI renderer rejects raw HTML injection (`javascript:` URLs, `dangerouslySetInnerHTML`, event-handler attributes).
- [ ] **Adversarial Iframe Escape Test:** A malicious test plugin running inside `sandbox="allow-scripts"` iframe attempts to:
  1. Read `window.parent.document.cookie`, `localStorage`, or parent DOM → MUST throw `SecurityError`.
  2. Navigate top window (`top.location = ...`) or open popups → MUST be blocked by sandbox flags.
  3. Issue `fetch()` to `/api/*` or `/broker-auth/*` → MUST be blocked by opaque origin + `connect-src 'none'`.
  4. Send forged `postMessage` calls for undeclared capabilities or Tier 2 approvals → MUST be rejected by the parent bridge and backend permission validator.

---

## 2. Sign-Off Record Format (For PRs / Milestones)

```markdown
### Codex Security Gate Sign-Off
- **WP / Milestone:** WP-XX
- **Gate ID(s):** G-XXX-N
- **Commit SHA:** `<sha>`
- **Checks Verified:** <list of automated tests + adversarial probes run>
- **Findings:** None / <blocking issues>
- **Verdict:** `SECURITY-APPROVED` | `CHANGES-REQUIRED`
```
