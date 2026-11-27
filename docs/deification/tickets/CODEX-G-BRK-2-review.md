# Codex Security Gate Brief — `G-BRK-2` [CRITICAL] (WP-06: Go Broker Tier 2 WebAuthn/TOTP & `vps_control`)

> **Assigned Agent:** **Codex** (Fresh Adversarial Read-Only Audit Session) + **Antigravity** (Integration Sign-Off)  
> **Target Branch:** `deify/wp-06-broker-tier2-auth`  
> **Reference Contracts:**
> - `docs/deification/02-CONTRACTS.md` (**Contract A.2, A.3, A.4**)
> - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-BRK-2` [CRITICAL]**)
> - `docs/deification/tickets/WP-06-go-broker-tier2-auth.md`

---

## 1. Threat Model & Adversarial Premise (CRITICAL)
Assume an attacker has **FULL RCE inside the rootless agent container**, controlling:
- Every byte sent over `/run/agent-broker/broker.sock`.
- All container environment variables, container memory, Python code, and container-side FastAPI/session state (including any container-held signing secret if leaked).
- The ability to open concurrent connections, craft arbitrary JSON-RPC frames, race pending approvals, and spoof headers.

The attacker does **NOT** have access to:
- Host-only `/etc/agent-broker/owner_credentials.json` or `/etc/agent-broker/policy.yaml`.
- The Owner's physical WebAuthn authenticator or TOTP secret.
- Direct bypass around Caddy's `/broker-auth/*` routing to the host broker HTTP auth listener (though verify what happens if the attacker CAN reach localhost/socket or tries CSRF/Origin/RP-ID forgery).

Your job is to adversarially audit `broker/`, `core/vps_client.py`, and `tests/deification/test_wp06_vps_client.py`, attempt to break Tier 2 forgery resistance, and issue a binding verdict (`SECURITY-APPROVED` or `CHANGES-REQUIRED`).

---

## 2. Mandatory Adversarial Audit Checklist

### A. Cryptographic Action-Hash Binding & Zero TOCTOU
1. **Canonical JSON Determinism:** How is `action_hash = SHA256(canonical_json({method, params}))` computed?
   - Can an attacker exploit JSON key ordering, duplicate keys, unknown extra params (`approval_id` vs payload fields), number formatting (`1` vs `1.0`), Unicode escaping, or trailing whitespace to make two different Tier 2 operations collide on `action_hash` or bypass validation?
   - Does `host.exec`, `host.file_patch`, `firewall.apply`, and `systemd.unit_write` validate the exact parsed struct that is executed, AFTER hashing / matching canonical JSON?
2. **TOCTOU Parameter Swap:** Request approval for `host.exec(["ls", "/var/log"])` → approve on host → replay the same `approval_id` with `host.exec(["rm", "-rf", "/"])` or different `cwd`/`timeout`/method. MUST fail closed with `-32003 APPROVAL_INVALID` and log an audit event.
3. **Single-Use Atomicity & Concurrency Race:** If the container fires 10 concurrent RPC calls carrying the same valid `approval_id`, can more than ONE ever execute? Check mutex/atomic transition (`used: false -> true`) BEFORE executing the Tier 2 action!
4. **Expiry & Capacity DoS:** Does an expired `approval_id` (`> 120s`) always fail closed (`-32003`)? Can a compromised container flood Tier 2 challenge creations to OOM the broker or evict legitimate pending approvals?

### B. Host-Side WebAuthn Passkey & RFC 6238 TOTP Verification
5. **WebAuthn Cryptographic Verification:**
   - Is real cryptographic signature verification (ECDSA P-256 / Ed25519 / RSA over `authenticatorData || SHA256(clientDataJSON)`) actually implemented — NOT a mock or string comparison?
   - Does it check `clientDataJSON.type == "webauthn.get"`, exact `challenge` binding (`webauthn_challenge` + `action_hash`), `origin` allowlist, `SHA256(rpId)` matching `rpIdHash`, UP (User Present) flag, UV (User Verified) flag where required, and monotonic `signCount` / replay protection?
6. **TOTP Verification & Replay/Brute-Force Protection:**
   - Is constant-time comparison (`subtle.ConstantTimeCompare` / `hmac.Equal`) used?
   - Is TOTP step replay blocked (same 30s time-step cannot approve two requests or be reused)?
   - Does brute-force lockout enforce max 5 failed attempts per 15m (returning HTTP `429`) across concurrent requests without race conditions?
   - Must the client also confirm `action_hash` (and does `/broker-auth/challenge/{approval_id}` expose the exact human-readable summary + `action_hash` without leaking secrets)?
7. **Host Credential File Hardening:**
   - Does `/etc/agent-broker/owner_credentials.json` enforce safe file ownership/permissions (rejecting world/group-readable `0644` or symlink traps)?
   - Can `host.file_patch` or `systemd.unit_write` overwrite `/etc/agent-broker/owner_credentials.json`, `/etc/agent-broker/policy.yaml`, or `/var/log/agent-broker/audit.jsonl` without explicit review/restrictions or atomic temp-file symlink safety?

### C. Isolated HTTP Auth Listener (`/broker-auth/*`) & Dedicated Approval Origin
8. Does `/broker-auth/approve` enforce a **dedicated, broker-exclusive HTTPS approval origin** strictly distinct from the container PWA origin (`pwa_origin != origin`, rejecting requests carrying the PWA origin with `403`), strict `Origin` / `Sec-Fetch-Site` / `Host` checks, bounded request body sizes, timeouts, security headers (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`), and journal HTTP-layer `403` denials into `audit.jsonl`?
9. Does it bind ONLY to a host loopback/Unix socket (never `0.0.0.0`)?
10. Can a forged container request pass `"approved": true`, a guessed `approval_id`, or a valid Tier 1 `principal_token` to bypass Tier 2 host approval? MUST ALWAYS fail closed.

### D. Tier 2 Operations Hardening (`broker/internal/ops/tier2.go`)
11. `host.exec`: Strict explicit `argv` (no implicit `sh -c`), bounded timeout, bounded output cap (64 KiB wire-safe NDJSON), explicit `cwd` validation.
12. `host.file_patch`: Atomic write + backup with symlink/path safety (no silent follow of symlinks outside target or partial corrupt writes).
13. `firewall.apply` & `systemd.unit_write`: No shell injection, explicit validation, atomic write for unit files, full pre/post hash-chained audit logging (linked by `request_id` and `approval_id`).
14. **Operator Freedom Doctrine:** Verify authorized security/admin commands are NOT blocked by artificial command-regex nanny lists — Tier 2 protection is cryptographic host approval + explicit argv + audit, NOT censorship.

### E. Python `core/vps_client.py` & Tier 1/2 Contract Parity
15. Does `core/vps_client.py` enforce local RBAC pre-check (blocking non-owner Tier 1/2 calls before socket I/O), pass `principal_token` properly (compatible with `WP-05` broker protocol!), bound socket reads/timeouts, and translate `-32002 APPROVAL_REQUIRED` cleanly into `{status: "approval_required", approval_id, action_hash, expires_at, summary}`?
16. Does `WP-06` preserve all `WP-05` `G-BRK-1` invariants (including `principal_token` on Tier 0/1, pre-reserved audit capacity, 65,536-byte NDJSON frame cap, `/run/agent-broker-lock/broker.lock`)?

---

## 3. Required Verification Commands
Run inside `broker/` and repo root:
```bash
cd broker && go vet ./... && go test -race -count=1 -v ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/agent-broker-wp06-audit ./cmd/agent-broker
cd .. && PYTHONPATH=. python3 -m pytest -q --noconftest -o addopts="" tests/deification/test_wp06_vps_client.py
```

---

## 4. Required Sign-Off Output
Reply using the canonical sign-off block from `docs/deification/04-SECURITY-AUDIT-GATES.md` §2 (`SECURITY-APPROVED` or `CHANGES-REQUIRED` with exact file/line findings and repro steps).
