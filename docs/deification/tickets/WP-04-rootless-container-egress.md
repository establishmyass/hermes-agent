# WP-04 — Hardened Rootless Container, Modular Compose & Egress Isolation (`deploy/`)

> **Pipeline Assignment:** **Codex** (Primary Security Builder) · **Pi** (Standby Backup Only)  
> **Security Gate:** **Codex Gate `G-CONT-1`** (`docs/deification/04-SECURITY-AUDIT-GATES.md` §1) + Antigravity Integration Check  
> **Privacy Classification:** `SECURITY-BOUNDARY` — Codex & Antigravity lane (NOT for Claude Code).

---

## 1. Objective
Replace Hermes's monolithic 590-line image with a lean, hardened, multi-stage **rootless container** (`deploy/Dockerfile`), a modular **Compose stack** (`deploy/compose.yaml`) targeting a standard 4–8 GB CPU VPS with optional local privacy sidecars (`searxng`, pluggable `asr`, pluggable `tts`, `caddy`), and verified **egress blocking** against cloud metadata (`169.254.169.254/32`) and VPS host private/loopback admin ports—while allowing authorized outbound network/security research traffic freely.

---

## 2. Branch & File Ownership
- **Base branch:** `deify/main` (integrates cleanly after `WP-01`..`WP-03`)
- **Working branch:** `deify/wp-04-rootless-container`
- **Canonical references:**
  - `docs/deification/01-ARCHITECTURE.md` (§1.2, §2, §6)
  - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-CONT-1`**)
- **Allowed to create / modify:**
  - `deploy/Dockerfile`
  - `deploy/compose.yaml`
  - `deploy/compose.tailscale.yaml` (optional private-mesh override)
  - `deploy/egress-firewall.sh` (iptables/nftables helper blocking `169.254.169.254/32`, link-local `169.254.0.0/16`, and host private admin ports from the container bridge subnet)
  - `deploy/Caddyfile.example` (origin-isolated split routing: PWA + `/api/*` on `https://agent.<domain>` → container; dedicated broker-exclusive origin `https://approve.<domain>` → host broker `/run/agent-broker-auth/approve.sock` ONLY, zero container bytes on approval origin)
  - `deploy/verify-container-hardening.sh` (automated `G-CONT-1` smoke & adversarial egress test script)
- **Forbidden to touch:**
  - `broker/*`, `frontend/*`, `docs/deification/*`

---

## 3. Concrete Security & Engineering Requirements

### 3.1 Multi-Stage Rootless `deploy/Dockerfile`
1. **Stage 1 (`sqlite_build`):** Preserve upstream Hermes's pinned SQLite build (`>= 3.51.3`, WAL-reset fix + FTS5 trigram support) compiled from SHA-256 verified source on a digest-pinned Debian base.
2. **Stage 2 (`python_build`):** Build Python venv (`uv` / pinned wheels) and stage pinned headless Chromium (or Lightpanda) binaries.
3. **Stage 3 (`runtime` — final image):**
   - **Zero** compilers or build tools (`gcc`, `g++`, `make`, `cmake`, `python3-dev`), **zero** `docker-cli`, **zero** Xfce/VNC desktop packages, **zero** `setuid`/`setgid` binaries (strip SUID/SGID bits cleanly).
   - Non-root user (`UID 10001`, `GID 10001`, named `agent`); immutable `/opt/agent` owned by `root:root` (`0555`/`0444`), writable persistent state strictly under `/data` and bounded `tmpfs` `/tmp`.
   - Use tiny PID-1 zombie reaper (`tini` or `init: true`) so background processes & Chromium children never accumulate zombies.
   - `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`.

### 3.2 Modular Rootless `deploy/compose.yaml`
- **`agent` service (always enabled):**
  - `read_only: true`
  - `cap_drop: [ALL]`
  - `security_opt: ["no-new-privileges:true"]`
  - `pids_limit: 256`, `mem_limit: 4g` (configurable via env)
  - `tmpfs: ["/tmp:rw,nosuid,nodev,size=512m", "/run/user:rw,nosuid,nodev,size=64m"]`
  - Mounts ONLY `/data` volume and `/run/agent-broker:/run/agent-broker:ro` (NEVER `/var/run/docker.sock`, NEVER host `/`, NEVER `/etc/agent-broker/`).
- **Optional Compose Profiles:**
  - `profile: ["public"]` → `caddy` reverse proxy (TLS, security headers, rate limits, splits `/broker-auth/*` directly to Go Host Broker on host, NEVER proxied through `agent` container!).
  - `profile: ["searxng"]` → hardened rootless `searxng` container on internal Compose network (zero public port).
  - `profile: ["local-voice"]` → placeholder sidecar definitions (`asr`, `tts`) exposing standard OpenAI-compatible HTTP endpoints on internal Compose network so any SOTA local ASR/TTS image drops right in later.

### 3.3 Egress Hardening (Self-Defense Without Operator Censorship)
- `deploy/egress-firewall.sh` blocks outbound traffic from the container network to:
  - `169.254.169.254/32` and `169.254.0.0/16` (cloud instance metadata endpoints)
  - `fd00:ec2::254/128` (IPv6 cloud metadata)
  - Host loopback / broker management ports (container reaches host ONLY via mounted Unix socket `/run/agent-broker/broker.sock`).
- Must **NOT** block general outbound TCP/UDP/HTTPS or operator-authorized network targets.

---

## 4. Required Verification (`G-CONT-1`)
`deploy/verify-container-hardening.sh` + static validation tests must prove:
1. Container runs as non-root UID (`>= 10000`), `CapEff == 0000000000000000`, rootfs write (`touch /opt/agent/x`) fails with `Read-only file system`.
2. Zero SUID/SGID binaries and zero `gcc`/`docker` binaries exist in the runtime image.
3. Neither `/var/run/docker.sock` nor host `/` appears anywhere in `deploy/compose.yaml`.
4. Egress rule verification confirms `169.254.169.254` fails closed from container netns while normal outbound HTTPS succeeds.
5. `scripts/deify_check.sh` passes.
