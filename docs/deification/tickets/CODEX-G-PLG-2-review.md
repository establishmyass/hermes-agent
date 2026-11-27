# Codex Security Gate Brief — `G-PLG-2` (WP-11: Creator Mode & Ephemeral Test Sandbox)

> **Assigned Agent:** **Codex** (Fresh Adversarial Read-Only Audit Session) + **Antigravity** (Integration Sign-Off)  
> **Target Branch:** `deify/wp-11-creator-sandbox`  
> **Reference Contracts:**
> - `docs/deification/02-CONTRACTS.md` (**Contract B.5**)
> - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-PLG-2`**)
> - `docs/deification/tickets/WP-11-creator-mode-sandbox.md`

---

## 1. Threat Model & Adversarial Audit Scope
Assume an agent session in Creator Mode has been prompt-injected and attempts to author a malicious plugin that either:
1. Writes outside `.staging/` directly into `/data/plugins/active/` or core code.
2. Executes arbitrary code in the main server process before sandbox completion, or breaks out of sandbox resource/network/secret bounds.
3. Exploits TOCTOU between sandbox verification and promotion (mutating `.staging/<id>/<rev>/` AFTER sandbox test passes and BEFORE promotion).
4. Escalates privileges under Owner-authorized auto-approve (sneaking `secrets`, `network_egress`, `external_control`, `workspace_fs: rw`, `sandboxed_iframe`, `routes`, or `tier: kernel`).

Audit `core/kernel/sandbox_runner.py`, `core/kernel/creator.py`, `tools/creator_tool.py`, and `tests/deification/test_wp11_creator_sandbox.py`, and issue a binding verdict (`SECURITY-APPROVED` or `CHANGES-REQUIRED`).

---

## 2. Mandatory Adversarial Audit Checklist

1. **Staging Path & Symlink Containment:** Can `plugin_id`, `rev`, or staged relative file paths escape `<data_root>/plugins/.staging/<plugin_id>/<rev>/` via `..`, absolute paths, symlinks, or hardlinks?
2. **Zero Main-Process Import Before Promotion:** Are staged files strictly validated and imported ONLY inside the throwaway sandbox subprocess (NEVER imported into the parent runtime before verified promotion)?
3. **Ephemeral Sandbox Resource & Env Isolation (`sandbox_runner.py`):**
   - `RLIMIT_AS` (`<= 256 MiB`), `RLIMIT_CPU` (`<= 15s`), parent wall-clock timeout (`<= 15s`) with SIGKILL + process-group cleanup (`start_new_session=True` / `os.killpg` so forked children cannot outlive timeout!).
   - Scrubbed env (`secrets: []`), zero network helpers, zero VPS broker access, `close_fds=True`.
   - Verifies clean `unmount()` / `dispose()` with zero leaked registrations or background threads.
4. **TOCTOU Integrity Between Sandbox Test & Promotion:**
   - Does `CreatorManager` hash/freeze the staged revision tree (content digest across all files + manifest) when sandbox verification passes, and re-verify that exact digest atomically during promotion so mutating staged files post-test invalidates approval?
5. **Hard Auto-Approve Escalation Gate:**
   - Even when `auto_approve_authorized_by_owner=True`, verify auto-promotion is BLOCKED unless ALL zero-privilege invariants hold simultaneously (`SandboxReport.passed`, `tier == "isolated"`, `secrets == ()`, `network_egress in ((), ("none",))`, `external_control == "none"`, `workspace_fs in ("none", "ro")`, `ui_widget in ("none", "declarative")`, and no elevated routes/hooks).
   - Any plugin requesting `tier: kernel` MUST be hard-rejected, never queued as approvable.
   - Verify non-Owner actors (`Member` / `Viewer`) cannot authorize auto-approve or approve staged promotions.

---

## 3. Required Verification Commands
```bash
scripts/deify_check.sh --hygiene --python
PYTHONPATH=. python3 -m pytest -q --noconftest -o addopts="" tests/deification/test_wp11_creator_sandbox.py
```

---

## 4. Required Sign-Off Output
Reply using the canonical sign-off block from `docs/deification/04-SECURITY-AUDIT-GATES.md` §2 (`SECURITY-APPROVED` or `CHANGES-REQUIRED` with exact file/line findings).
