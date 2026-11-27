# Codex Security Gate Brief — `G-SEC-2` (WP-03: Core Tools, Audio HTTP Backends & Env Scrubbing)

> **Assigned Agent:** **Codex** (Fresh Read-Only Adversarial Security Audit)  
> **Target Worktree / Branch:** `/tmp/deify-lanes/codex-wp-03` (`deify/wp-03-core-tools`)  
> **Reference Contracts:**
> - `docs/deification/01-ARCHITECTURE.md` (§1.2, §3.1)
> - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-SEC-2`**)

---

## 1. Mandatory Adversarial Audit Checklist (`G-SEC-2`)
1. **Subprocess Env Scrubbing (`tools/environments/local.py`):**
   - Verify `terminal` / `process_manage` spawn with an explicit allowlist and strip server secrets (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `AUTH_SECRET`, `DB_ENCRYPTION_KEY`, `TIER1_HMAC_KEY`, etc.).
2. **Workspace Path Containment (`tools/file_tools_paths.py`, `tools/asr_tool.py`):**
   - Verify canonicalized path containment rejects `..`, absolute paths outside `workspace_root`, NUL bytes, and symlink escapes pointing to `/data/secrets/`, `/run/agent-broker/`, or sibling workspaces.
3. **Audio HTTP Providers (`tools/audio_http_providers.py`, `tools/asr_tool.py`):**
   - Verify strict file-size cap (`<= 25 MiB`), media/file validation, timeout bounds, and that upstream API keys NEVER leak in error strings, tracebacks, or JSON responses.
4. **Toolset Surface & Zero Operator Censorship:**
   - Verify `_HERMES_CORE_TOOLS` contains ONLY the canonical ~14-tool core (no `kanban_*`, `computer_use`, `image_generate`, `manage_connections`).
   - Confirm ZERO legacy shell command-regex nanny blocks were introduced.
5. **External Control Stub (`tools/system_control_tool.py`):**
   - Verify `vps_control` fails closed cleanly when unbound and validates input parameters strictly before invoking `SystemControlClient`.

---

## 2. Verification & Output Format
Run `./scripts/deify_check.sh` and report using the canonical `Codex Security Gate Sign-Off` block (`SECURITY-APPROVED` or `CHANGES-REQUIRED` with exact file/line findings).
