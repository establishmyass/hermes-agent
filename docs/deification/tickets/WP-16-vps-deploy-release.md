# WP-16 — Hardened VPS Deployment Pack & Final End-to-End Release Audit (`deploy/`)

> **Pipeline Assignment:** **Codex + Antigravity** · **Gate:** **Codex Final Release Audit** (Full `TB-1`..`TB-6` Sweep)

---

## 1. Objective
Assemble the turnkey, production-hardened VPS deployment stack unifying the rootless agent container (`deploy/Dockerfile`), Go Host Broker systemd service (`broker/`), clean-slate React PWA (`frontend/`), Caddy public HTTPS reverse proxy with split `/broker-auth/*` routing, optional Tailscale private overlay, optional local privacy sidecars (`searxng`, pluggable `asr`/`tts`), and a full end-to-end `TB-1`..`TB-6` adversarial verification sweep.

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main` (after `WP-04`, `WP-06`, `WP-08`, `WP-11`, `WP-12`, `WP-15` merge)
- **Working branch:** `deify/wp-16-vps-deploy-release`
- **Files Allowed:**
  - `deploy/Caddyfile` (automatic TLS, HSTS, strict CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, rate limits, **strict origin isolation**: dedicated `approve.<domain>` → Go Host Broker `/run/agent-broker-auth/approve.sock` ONLY; `agent.<domain>` `/api/*` + PWA static → rootless agent container, with zero `/broker-auth/*` exposure on the PWA origin)
  - `deploy/compose.yaml` & `deploy/compose.tailscale.yaml` (directory bind mount `/run/agent-broker:/run/agent-broker`, read-only rootfs, `cap_drop: [ALL]`, `no-new-privileges`, optional `public`, `searxng`, `local-voice` profiles)
  - `deploy/install-broker.sh` (idempotent host installer for static `agent-broker` binary, `/etc/agent-broker/policy.yaml` `0640`, `/run/agent-broker` `0750`, `/var/log/agent-broker` `0750`, `systemd` unit + `agent-broker enroll-owner` bootstrap)
  - `deploy/README.md` (concise operator deployment, backup/restore, broker restart, and Tailscale/public switchover runbook)
  - `tests/deification/test_wp16_deploy_contracts.py` (static + integration contract checks verifying Caddy split-routing, directory socket mount, zero Docker socket mounts, CSP/HSTS headers, and full `scripts/deify_check.sh --all` green!)

---

## 3. Final Release Exit Gate (All 6 Trust Boundaries Verified)
- [ ] `TB-1`: Caddy TLS + WebAuthn/TOTP + CSRF + one-use WS tickets
- [ ] `TB-2`: Strict CSP + Declarative JSON-UI + `sandbox="allow-scripts"` iframe isolation
- [ ] `TB-3`: Directory-mounted `/run/agent-broker/` restart-safe socket + Go Broker Tier 0/1/2 + unforgeable host-verified Tier 2 Passkey/TOTP
- [ ] `TB-4`: Forced `tier: isolated` `PluginHost` + scrubbed env + Creator Mode ephemeral sandbox + escalation lock
- [ ] `TB-5`: Multi-user RBAC + isolated Engagement Workspaces + FTS5 `'secure-delete'` + WAL-truncated wipe + signed exports
- [ ] `TB-6`: Rootless read-only container + metadata (`169.254.169.254`) & host-loopback egress block + zero operator censorship on authorized targets
- [ ] `scripts/deify_check.sh` passes 100% across Python, Go (`broker/`), and TypeScript (`frontend/`).
