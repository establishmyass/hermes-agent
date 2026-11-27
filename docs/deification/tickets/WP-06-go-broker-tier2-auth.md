# WP-06 — Go Host Broker Tier 2 Cryptographic Auth & Python `vps_control` Client

> **Pipeline Assignment:** **Codex** (Primary Security Builder) · **Pi** (Standby Backup Only)  
> **Security Gate:** **Codex Gate `G-BRK-2` [CRITICAL]** (`docs/deification/04-SECURITY-AUDIT-GATES.md` §1) + Antigravity Integration Verification  
> **Privacy Classification:** `SECURITY-BOUNDARY` — Codex & Antigravity lane (NOT for Claude Code).

---

## 1. Objective
Extend the Go Host Broker (`WP-05`) with **forgery-resistant Tier 2 operations** (`host.exec`, `host.file_patch`, `firewall.apply`, `systemd.unit_write`) protected by **host-side WebAuthn Passkey + TOTP challenge verification** at an isolated HTTP route (`/broker-auth/approve`, routed directly by Caddy and NEVER proxied through the container), and implement the Python Unix-socket `SystemControlClient` wiring `vps_control` in core.

**Core Security Invariant:** Even if an attacker achieves **full RCE inside the rootless container** and controls every byte written to `/run/agent-broker/broker.sock`, they MUST NOT be able to execute or forge approval for any Tier 2 action.

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main` (after `WP-05` & `WP-03` merge)
- **Working branch:** `deify/wp-06-broker-tier2-auth`
- **Canonical references:**
  - `docs/deification/02-CONTRACTS.md` (**Contract A.2, A.3, A.4**)
  - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-BRK-2`**)
- **Allowed to create / modify:**
  - `broker/internal/auth/` (host-side WebAuthn Passkey + TOTP verifier, `/etc/agent-broker/owner_credentials.json` loader, single-use `action_hash`-bound approval store with `120s` TTL and strict rate limiting)
  - `broker/internal/httpauth/` (minimal isolated HTTP listener on loopback/host Unix socket for `/broker-auth/challenge/{approval_id}` and `/broker-auth/approve`, with strict Origin/RP-ID checks)
  - `broker/internal/ops/tier2.go` (`host.exec(argv, cwd, timeout)` with explicit argv—no implicit shell unless explicitly passed as argv and shown verbatim in approval summary, `host.file_patch(path, diff)` with atomic write + backup, `firewall.apply(rule)`, `systemd.unit_write(unit, content)`)
  - `broker/internal/rpc/` & `broker/cmd/agent-broker/` (wire Tier 2 challenge creation and verified execution + CLI helper `agent-broker enroll-owner` for registering Passkey/TOTP credentials on host)
  - `core/vps_client.py` (Python Unix-socket JSON-RPC 2.0 `SystemControlClient` binding `tools/system_control_tool.py` with RBAC guard)
  - `tests/deification/test_wp06_vps_client.py`
- **Forbidden to touch:**
  - `docs/deification/*`, `frontend/*`

---

## 3. Concrete Technical & Cryptographic Requirements

### 3.1 Action-Hash Binding (Zero TOCTOU Parameter Swaps)
1. When container requests a Tier 2 method `(method, params)`:
   - Broker computes `action_hash = SHA256(canonical_json({method, params}))` (sorted keys, deterministic UTF-8 encoding).
   - If `approval_id` is absent: broker creates a pending approval record `{approval_id, action_hash, summary, actor_user_id, webauthn_challenge, expires_at = now + 120s, used = false}`, logs `decision: "approval_required"` to `audit.jsonl`, and returns JSON-RPC error `-32002 APPROVAL_REQUIRED` with `{approval_id, expires_at, action_hash, summary}`.
2. Owner completes verification directly against `/broker-auth/approve` (via Caddy):
   - Submits either a valid **WebAuthn assertion** signed over `webauthn_challenge || action_hash` verified against `/etc/agent-broker/owner_credentials.json`, OR a valid **RFC 6238 TOTP code** (replay-protected: same 30s time-step cannot be reused, max 5 failed attempts per 15m with lockout) plus `approval_id` and `action_hash` confirmation.
   - Upon verification, broker marks `approval_id` as `approved` (still single-use, still bound to `action_hash` and original TTL).
3. When container retries the Tier 2 RPC carrying `approval_id`:
   - Broker atomically consumes (`used: false -> true` under lock) ONLY if `approved == true`, `now < expires_at`, AND `SHA256(canonical_json({method, params})) == record.action_hash`.
   - Any mismatch, replay, expiry, or missing host approval returns `-32003 APPROVAL_INVALID` and logs a tamper/denial audit event.

### 3.2 Python `vps_control` Client (`core/vps_client.py`)
- Implements `SystemControlClient` protocol from `WP-03`.
- Enforces local RBAC pre-check (refuses Tier 1/2 calls if `actor_role != "owner"` before even touching the socket—defense in depth alongside broker-side checks).
- Translates `-32002 APPROVAL_REQUIRED` into a structured tool response `{status: "approval_required", approval_id, action_hash, expires_at, summary}` so the PWA renders the live Passkey/TOTP Approval Modal cleanly.

---

## 4. Required Adversarial Test Suite (`G-BRK-2`)
Both `broker/` (`go test -race ./...`) and `tests/deification/test_wp06_vps_client.py` MUST verify:
1. **Container-RCE Forgery Simulation:** Direct Unix-socket client attempting `host.exec` with synthetic `"approved": true`, guessed `approval_id`, or forged headers MUST fail with `-32002` / `-32003`.
2. **TOCTOU Parameter Swap Test:** Approve `host.exec(["ls", "/var/log"])`, then submit `host.exec(["rm", "-rf", "/"])` with the same `approval_id` → MUST fail with `-32003 APPROVAL_INVALID`.
3. **Replay & Expiry Tests:** Reusing a consumed `approval_id` fails with `-32003`; using an expired approval (`> 120s`) fails with `-32003`; reusing the same TOTP window fails.
4. **Rate-Limit Lockout Test:** >5 invalid TOTP attempts trigger temporary lockout (`429`).
5. **Happy-Path E2E:** Request Tier 2 → verify host challenge via valid test WebAuthn/TOTP credential → execute exact hashed command → verify hash-chained `audit.jsonl` records full lifecycle.
6. `scripts/deify_check.sh` passes completely.
