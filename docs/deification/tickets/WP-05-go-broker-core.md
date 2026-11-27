# WP-05 — Go VPS Host Broker Core (`broker/`)

> **Pipeline Assignment:** **Codex** (Primary Security Builder — parallel lane with zero coupling to Python WP-01) · **Pi** (Standby Backup Only)  
> **Security Gate:** **Codex Gate `G-BRK-1`** (fresh adversarial audit pass + Antigravity integration verification per `docs/deification/04-SECURITY-AUDIT-GATES.md` §1) — MUST pass before merge  
> **Privacy Classification:** `SECURITY-BOUNDARY` — Codex & Antigravity lane (NOT for Claude Code); uses synthetic unit/integration fixtures only.

---

## 1. Objective
Build the standalone, single-static-binary **Go VPS Host Broker** (`broker/`) that runs under `systemd` on the bare VPS host (outside the rootless agent container) and exposes strictly typed, policy-enforced **Tier 0** (read-only) and **Tier 1** (allowlisted operational) RPC methods over a mounted Unix domain socket, backed by an append-only hash-chained audit log.

> **Note:** Tier 2 host-verified WebAuthn/TOTP approval endpoints (`host.exec`, `host.file_patch`, `firewall.apply`) are implemented in `WP-06`. However, `WP-05` MUST wire the Tier 2 policy classifier so any Tier 2 method fails closed with `-32002 APPROVAL_REQUIRED` (and never executes without `WP-06`'s verifier).

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main`
- **Working branch:** `deify/wp-05-go-broker-core`
- **Canonical contracts:**
  - `docs/deification/02-CONTRACTS.md` (**Contract A**)
  - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-BRK-1`**)
- **Allowed to create/modify:**
  - `broker/go.mod`, `broker/go.sum`
  - `broker/cmd/agent-broker/main.go`
  - `broker/internal/rpc/` (Unix socket server, NDJSON JSON-RPC 2.0 framing, `SO_PEERCRED` peer check, timeouts, frame size caps)
  - `broker/internal/policy/` (YAML policy parser, Tier 0/1/2 router, strict allowlist validation, RBAC role checks)
  - `broker/internal/ops/` (clean interfaces + real Linux/systemd/container adapters + mockable fakes for tests)
  - `broker/internal/audit/` (append-only SHA-256 hash-chained `audit.jsonl` writer + chain verifier)
  - `broker/policy.example.yaml` (sanitized example policy file)
  - `deploy/agent-broker.service` (hardened systemd unit file for the bare host)
- **Forbidden to touch:**
  - Any Python files, `docs/deification/*`, or `frontend/*`

---

## 3. Concrete Technical Requirements

### 3.1 Transport & Socket Hardening (`internal/rpc`)
1. Listen on configurable Unix domain socket path (default `/run/agent-broker/broker.sock`), unlink stale socket safely on startup, set permissions `0660` (configurable group GID).
2. Enforce `SO_PEERCRED` (`syscall.GetsockoptUcred` on Linux): reject connections whose peer UID/GID does not match configured `allowed_peer_uids` / `allowed_peer_gids` (with an injectable checker interface for unit tests).
3. Framing: Newline-delimited JSON-RPC 2.0 (`\n` terminated):
   - Hard max line/frame size: `1 MiB` (`1048576` bytes); oversized frame closes connection immediately with `-32600` / frame-too-large error without OOM.
   - Read/write deadline per request: `30s` (configurable, bounded).
   - Bounded concurrent connections (e.g., max `64` active connections; reject excess with `-32004 RATE_LIMITED`).
4. Graceful shutdown on `SIGINT`/`SIGTERM` (stops accepting, drains active requests up to 10s, removes socket).

### 3.2 Policy Engine (`internal/policy`)
1. Load static policy from host-only YAML (default `/etc/agent-broker/policy.yaml`, verify file is NOT world-writable on startup unless `--dev-insecure-policy` flag is explicitly passed in tests).
2. Policy schema includes:
   - `allowed_peer_uids`, `allowed_peer_gids`
   - `tier1_allowed_units`: exact list of systemd unit names (e.g., `["caddy.service"]`)
   - `tier1_container_label`: required container label key/value (default `managed-by=deified-agent`)
   - `tier1_preset_scripts`: map of `preset_name -> { path, allowed_args_regex, timeout_sec }`
   - `proxy_reload_command`: exact argv list (no shell interpolation!)
3. **Strict Input Validation (Zero Shell Injection):**
   - NEVER invoke `sh -c` or `/bin/bash -c` anywhere in Tier 0 or Tier 1 ops! Always pass explicit `exec.CommandContext(ctx, bin, argv...)`.
   - Unit names must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(service|timer|socket)$` AND be exact members of `tier1_allowed_units` for Tier 1 mutations (reject `..`, `*`, `@`, whitespace, control chars).
   - `actor_role` in request metadata MUST be enforced: Tier 1 requires `owner`; Tier 0 permits `owner` and explicitly granted `member`.
   - Any Tier 2 method (`host.exec`, `host.file_patch`, `firewall.apply`, `systemd.unit_write`) MUST fail closed with `-32002 APPROVAL_REQUIRED` in `WP-05`.
   - Unknown methods fail closed with `-32601 Method not found` (and write an audit entry).

### 3.3 Operations (`internal/ops`)
Implement behind clean Go interfaces so unit tests run hermetically without root/systemd/Podman:
- **Tier 0:**
  - `host.metrics`: CPU load, memory, disk usage, uptime (via `/proc` + `syscall.Statfs`, no external binary required).
  - `systemd.status`: unit active state, substate, PID, memory (via `systemctl show` with strict unit validation).
  - `systemd.logs`: bounded tail (`max_lines <= 500`, max output `64 KiB`) via `journalctl --no-pager -n <N> -u <unit>`.
  - `container.list` & `container.logs`: Podman/Docker socket or CLI with bounded output (`<= 64 KiB`), scoped to `tier1_container_label` by default.
  - `audit.tail`: read last `N <= 200` entries from `audit.jsonl` + chain integrity verification flag.
- **Tier 1 (`owner` only):**
  - `systemd.restart(unit)`: exact-allowlisted unit only.
  - `container.start` / `container.stop` / `container.restart`: verifies target container carries `managed-by=deified-agent` label via host inspect BEFORE acting (refuses if unlabeled or missing!).
  - `proxy.reload`: runs configured `proxy_reload_command` argv directly.
  - `script.run(preset_name, args)`: runs allowlisted preset script path directly (no shell), validating every arg against policy regex and enforcing timeout.

### 3.4 Hash-Chained Audit Log (`internal/audit`)
- Append-only JSONL file (`0640`, `O_APPEND|O_CREATE|O_WRONLY`) with mutex serialization.
- Each entry records: `seq`, `timestamp_utc`, `request_id`, `actor_user_id`, `actor_role`, `workspace_id`, `method`, `tier`, `target`, `decision` (`allow`|`deny`|`error`), `error_code`, `prev_hash`, `entry_hash` (`SHA256(prev_hash + canonical_entry_json)`).
- Provide `VerifyChain(path string) error` function that detects any modified, deleted, or reordered line.

### 3.5 Minimal Dependencies (Zero External Modules Preferred)
- **Zero third-party Go modules preferred** (Go standard library ONLY — support JSON policy and/or a strict minimal YAML-subset parser for `policy.yaml`, so `broker/` compiles and tests 100% offline inside a network-isolated sandbox with zero supply-chain attack surface on the bare VPS host!).
- Must compile cleanly as a static Linux binary: `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/agent-broker`.

---

## 4. Required Tests (`go test -race -count=1 ./...`)
1. **Framing & DoS tests:** Oversized frame (`> 1 MiB`) rejected without panic/OOM; invalid JSON returns `-32700`; connection limit returns `-32004`; request timeout cancels long-running op.
2. **Policy & Injection adversarial tests:**
   - Unit traversal/wildcard/template injection (`../sshd.service`, `*.service`, `foo@bar.service`, `caddy.service; id`) rejected with `-32001 POLICY_DENIED`.
   - Unlabeled container mutation rejected with `-32001 POLICY_DENIED`.
   - `member` / `viewer` attempting Tier 1 returns `-32001 POLICY_DENIED`.
   - Any Tier 2 call (`host.exec`, `host.file_patch`, `firewall.apply`) fails closed with `-32002 APPROVAL_REQUIRED`.
3. **Audit chain integrity tests:** Every allowed and denied request writes a record; mutating any single byte in `audit.jsonl` causes `VerifyChain()` to return an error.
4. **End-to-end Unix socket test:** Real temporary Unix socket listener serving mock ops over NDJSON JSON-RPC 2.0, verified under `-race`.
5. `scripts/deify_check.sh --broker` passes cleanly.

---

## 5. Deliverable Checklist
- [ ] Branch `deify/wp-05-go-broker-core` cleanly rebased on `deify/main`
- [ ] `CGO_ENABLED=0 go build ./cmd/agent-broker` produces static binary
- [ ] `scripts/deify_check.sh --broker` (`go vet` + `go test -race`) passes
- [ ] Ready for **Codex Gate `G-BRK-1`** review (`docs/deification/tickets/CODEX-G-BRK-1-review.md`)
