# Codex Security Gate Brief — `G-BRK-1` (WP-05: Go Host Broker Core)

> **Assigned Agent:** **Codex** (Fresh Adversarial Security Audit Session) + **Antigravity** (Integration Sign-Off)  
> **Target Branch:** `deify/wp-05-go-broker-core`  
> **Reference Contracts:**
> - `docs/deification/02-CONTRACTS.md` (**Contract A**)
> - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-BRK-1`**)

---

## 1. Threat Model & Review Scope
Assume the rootless agent container has been **compromised via prompt injection or RCE**, giving an attacker arbitrary read/write access to `/run/agent-broker/broker.sock` (and full control over all JSON-RPC payloads sent over that socket). The bare VPS host runs `agent-broker` under `systemd`.

Your job is to adversarially audit `broker/` and `deploy/agent-broker.service` and issue a binding verdict (`SECURITY-APPROVED` or `CHANGES-REQUIRED`).

---

## 2. Mandatory Adversarial Audit Checklist

### A. Socket & Peer Authentication
1. Does the Unix socket enforce `0660` permissions and avoid TOCTOU races on socket creation/unlink (e.g., safely handling symlink traps in `/run/agent-broker/`)?
2. Is `SO_PEERCRED` verified on every accepted connection before reading RPC frames?
3. Does policy loading refuse world-writable or container-writable `/etc/agent-broker/policy.yaml`?

### B. Command, Unit & Container Injection
4. Verify **zero** calls to `sh -c`, `bash -c`, or string-concatenated command execution anywhere in `broker/internal/ops/`.
5. Attempt bypasses against `systemd.status`, `systemd.logs`, `systemd.restart`:
   - Path traversal (`../sshd.service`), globbing (`*.service`), template args (`user@0.service`), newlines/null bytes, flag injection (`--root=/`, `-H ...`).
6. Attempt bypasses against `container.start/stop/restart/logs`:
   - Container ID/name flag injection (`--privileged`, `-f`).
   - Targeting an unlabeled host container (e.g., `caddy` or unrelated container without `managed-by=deified-agent`). Verify label inspection happens **host-side** right before action and is never trusted from client params.
7. Attempt bypasses against `script.run(preset_name, args)`:
   - Unknown preset names, path traversal in preset name, argument flag injection bypassing `allowed_args_regex`, missing execution timeout.

### C. Privilege & Tier Enforcement
8. Can a request claiming `actor_role: "member"` or empty/missing role invoke ANY Tier 1 method? Must fail closed (`-32001`).
9. Can ANY Tier 2 method (`host.exec`, `host.file_patch`, `firewall.apply`, `systemd.unit_write`) be executed in `WP-05`? Must unconditionally fail closed (`-32002 APPROVAL_REQUIRED`).
10. Verify `policy.yaml` cannot be modified or overwritten through any exposed RPC method.

### D. DoS & Resource Exhaustion
11. Verify frame size cap (`1 MiB`) is enforced *during streaming read* (e.g., `io.LimitReader` / `bufio.Scanner` with bounded buffer), NOT after allocating an unbounded `ReadBytes('\n')`!
12. Verify connection cap, read/write deadlines (`30s`), and output caps (`64 KiB` for logs/metrics) prevent container-side memory/FD exhaustion of the host broker.

### E. Audit Log Integrity & Systemd Hardening
13. Verify every request—including malformed JSON, policy denials, and errors—emits a hash-chained `audit.jsonl` record.
14. Verify `VerifyChain()` catches line modification, deletion, and reordering.
15. Audit `deploy/agent-broker.service` for least-privilege systemd directives (`NoNewPrivileges`, `ProtectSystem`, `PrivateTmp`, `RestrictAddressFamilies`, etc., balanced so Tier 1 ops still work cleanly).

---

## 3. Required Verification Commands
Run inside `broker/`:
```bash
go vet ./...
go test -race -count=1 -v ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/agent-broker-test ./cmd/agent-broker
```

---

## 4. Required Sign-Off Output
Reply using the canonical sign-off block from `docs/deification/04-SECURITY-AUDIT-GATES.md` §2 (`SECURITY-APPROVED` or `CHANGES-REQUIRED` with exact file/line findings and repro tests).
