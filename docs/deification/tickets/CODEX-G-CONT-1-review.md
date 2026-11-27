# Codex Security Gate Brief — `G-CONT-1` (WP-04: Rootless Container, Modular Compose & Egress Hardening)

> **Assigned Agent:** **Codex** (Fresh Adversarial Read-Only Audit Session) + **Antigravity** (Integration Sign-Off)  
> **Target Branch:** `deify/wp-04-rootless-container`  
> **Reference Contracts:**
> - `docs/deification/01-ARCHITECTURE.md` (§1.2, §2, §6)
> - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-CONT-1`**)
> - `docs/deification/tickets/WP-04-rootless-container-egress.md`

---

## 1. Threat Model & Adversarial Audit Scope
Assume an attacker achieves arbitrary code execution inside the `agent` container. Your job is to audit `deploy/Dockerfile`, `deploy/compose.yaml`, `deploy/compose.tailscale.yaml`, `deploy/egress-firewall.sh`, `deploy/Caddyfile.example`, and `deploy/verify-container-hardening.sh` to verify hard OS/container/network self-defense WITHOUT artificial operator censorship.

---

## 2. Mandatory Adversarial Audit Checklist

### A. Container Image Hardening (`deploy/Dockerfile`)
1. Are base images digest-pinned (or strictly pinned), and is the upstream SQLite (`>= 3.51.3`) build SHA-256 verified?
2. Does the final runtime stage run strictly as a non-root user (`USER >= 10000`, e.g., `10001:10001`)?
3. Are ALL SUID/SGID bits stripped cleanly (`chmod -s` / `find / -perm /6000`), and are compilers (`gcc`, `g++`, `make`, `cmake`), `docker-cli`, and Xfce/VNC bloat absent from the runtime stage?
4. Is `/opt/agent` owned by `root:root` (`0555`/`0444`) so the non-root container process cannot mutate code even without `read_only: true`?
5. Is PID 1 zombie reaping (`tini` or `init: true`) present?

### B. Compose Isolation (`deploy/compose.yaml`, `deploy/compose.tailscale.yaml`)
6. Does `agent` enforce `read_only: true`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, bounded `tmpfs` (`nosuid,nodev`), `pids_limit`, and memory limit?
7. Verify `/var/run/docker.sock`, host `/`, `/etc/agent-broker/`, and `/run/agent-broker-lock/` are NEVER mounted anywhere in any compose file.
8. Verify the broker mount uses the restart-safe read-only directory bind mount `/run/agent-broker:/run/agent-broker:ro` (Contract A.1) and NOT a single stale `.sock` file bind mount.
9. Verify optional profiles (`public`, `searxng`, `local-voice`) keep internal sidecars (`searxng`, `asr`, `tts`) off public host interfaces (`0.0.0.0`).

### C. Caddy Origin-Isolated Split-Plane Routing (`deploy/Caddyfile.example`)
10. Does Caddy serve the dedicated broker approval origin (`approve.<domain>`) EXCLUSIVELY from the host broker Unix socket (`/run/agent-broker-auth/approve.sock`) with ZERO container HTML/JS/ServiceWorker bytes on that origin, and NEVER expose `/broker-auth/*` on the container PWA origin (`agent.<domain>`)?
11. Does Caddy emit strict security headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, strict CSP) and prevent path-normalization tricks (e.g., `/%62roker-auth/...` or `//broker-auth/...`) from misrouting?

### D. Egress Firewall (`deploy/egress-firewall.sh`) — Self-Defense Without Operator Censorship
12. Does `egress-firewall.sh` fail closed against `169.254.169.254/32`, `169.254.0.0/16`, `fd00:ec2::254/128`, and VPS host loopback/private admin ports from the container bridge subnet?
13. Verify it does NOT block general outbound TCP/UDP/HTTPS or authorized operator security research targets.
14. Verify idempotency, safe quoting (`set -euo pipefail`), and no shell injection in firewall rules.

---

## 3. Required Verification Commands
Run static checks + hardening verification suite:
```bash
scripts/deify_check.sh --hygiene --python
bash -n deploy/egress-firewall.sh deploy/verify-container-hardening.sh
```
(Plus run any pytest/static validation tests shipped with `WP-04`.)

---

## 4. Required Sign-Off Output
Reply using the canonical sign-off block from `docs/deification/04-SECURITY-AUDIT-GATES.md` §2 (`SECURITY-APPROVED` or `CHANGES-REQUIRED` with exact file/line findings).
