# Codex Security Gate Brief — `G-PLG-1` (WP-10: Out-of-Process `PluginHost` & Thin Legacy Adapter)

> **Assigned Agent:** **Codex** (Fresh Adversarial Read-Only Audit Session) + **Antigravity** (Integration Sign-Off)  
> **Target Branch:** `deify/wp-10-isolated-plugin-host`  
> **Reference Contracts:**
> - `docs/deification/02-CONTRACTS.md` (**Contract B.2–B.4**)
> - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-PLG-1`**)
> - `docs/deification/tickets/WP-10-isolated-plugin-host.md`

---

## 1. Threat Model & Adversarial Premise
Assume a community plugin or legacy-adapted Hermes plugin running inside `PluginHost` is **actively malicious** (or compromised via prompt injection). It runs in the child Python process and controls every byte written over the framed JSON-RPC pipe to the parent process.

Your job is to adversarially audit `core/kernel/{host,host_child,host_wire,loader,legacy_adapter}.py`, any removed legacy plugin loaders, and `tests/deification/test_wp10_plugin_host.py`, and issue a binding verdict (`SECURITY-APPROVED` or `CHANGES-REQUIRED`).

---

## 2. Mandatory Adversarial Audit Checklist

### A. Forced Isolation & Manifest Enforcement
1. Can any non-builtin or legacy-adapted plugin ever load with `tier: kernel` (either via `plugin.yaml`, symlinked directory, manifest tampering, or `reload()`)? MUST unconditionally fail closed with `PermissionError`.
2. Are plugin IDs, entrypoints, and file paths validated against path traversal (`..`, absolute paths, symlinks escaping the plugin root)?

### B. Environment & Secret Scrubbing
3. Inspect child process spawning (`subprocess.Popen` / `asyncio.create_subprocess_exec`):
   - Is `env` built from an explicit minimal allowlist (`PATH`, `PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE`, etc.) + ONLY exact secret names approved in `manifest.permissions.secrets`?
   - Can ambient parent secrets (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `DEIFY_MASTER_KEY`, `TIER1_HMAC_KEY`, `SESSION_SECRET`, `PYTHONPATH` hijacking, `PYTHONSTARTUP`, `LD_PRELOAD`) leak into the child process?
   - Does the child inherit open sensitive file descriptors (`close_fds=True`)?

### C. Parent-Side Capability Enforcement (Zero Trust in Child)
4. Inspect EVERY child → parent RPC handler (`register_route`, `register_ui_slot`, `register_tool`, `read_workspace_file`, `write_workspace_file`, `vps_broker_call`, hook/event registration, etc.):
   - Is permission validation performed strictly on the **parent side** against the approved `manifest.permissions` (never trusting claims from the child)?
   - Can a plugin declare `routes: []` and still register an arbitrary `/api/*` or `/broker-auth/*` route or traverse out of `/api/plugins/<id>/*`?
   - Can a plugin declare `ui_widget: none` or `json_schema` and still register a `sandboxed_iframe` slot?
   - Can a plugin escalate to VPS Broker Tier 2, or call Tier 1 without explicit `external_control: tier1`?
   - Can a plugin escape workspace FS boundaries via `..` or symlinks if `workspace_fs` is granted?
   - Are denied capability attempts logged/audited?

### D. Framed Wire Protocol & Crash Containment
5. Check `host_wire.py` framing:
   - Are frame sizes strictly bounded BEFORE allocating memory (no OOM DoS from a malicious child sending a 2 GiB length prefix or unbounded line)?
   - Are malformed JSON, EOF, partial frames, and oversized replies handled cleanly without deadlocking or crashing the parent?
6. Check crash containment & load-generation guards:
   - What happens on `SIGKILL` (`os._exit(137)`), infinite loop / hang (per-call RPC timeout), or rapid crash loop?
   - Does a stale generation handle fail cleanly after reload/crash rather than dispatching to a new generation or hanging?
   - Does the restart budget (`3` deaths per `600s` window) halt crash-looping cleanly?
7. Check atomic disposal (`dispose()` / unload / reload):
   - Are child processes terminated (`terminate()` → `kill()` fallback + `wait()` so zero zombie processes leak)?
   - Are all tools, hooks, routes, UI slots, and background tasks removed with zero leakage?

### E. Thin Legacy Adapter & Amputation Integrity
8. Does `legacy_adapter.py` run legacy `register(ctx)` plugins strictly inside `tier: isolated` without adding legacy special cases into `core/kernel/bus.py`?
9. Did removing obsolete fragmented loaders (`hermes_cli/plugins*.py`, `plugins/plugin_loader.py`) leave any dangling imports in surviving core/CLI modules?

---

## 3. Required Verification Commands
Run inside the worktree:
```bash
scripts/deify_check.sh --hygiene --python
PYTHONPATH=. python3 -m pytest -q --noconftest -o addopts="" tests/deification/test_wp10_plugin_host.py tests/deification/test_wp09_cordis_bus.py tests/deification/test_wp01_amputation.py
```

---

## 4. Required Sign-Off Output
Reply using the canonical sign-off block from `docs/deification/04-SECURITY-AUDIT-GATES.md` §2 (`SECURITY-APPROVED` or `CHANGES-REQUIRED` with exact file/line findings and repro steps).
