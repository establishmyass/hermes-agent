# Codex Security Gate Brief — `G-SEC-1` (WP-02: 4-Wire LLM Core, Secret Store & Failover Router)

> **Assigned Agent:** **Codex** (Fresh Read-Only Adversarial Security Audit)  
> **Target Worktree / Branch:** `/tmp/deify-lanes/codex-wp-02` (`deify/wp-02-four-wire-llm`)  
> **Reference Contracts:**
> - `docs/deification/01-ARCHITECTURE.md` (§3.2)
> - `docs/deification/04-SECURITY-AUDIT-GATES.md` (**Gate `G-SEC-1`**)

---

## 1. Mandatory Adversarial Audit Checklist (`G-SEC-1`)
1. **Encrypted-at-Rest Secret Store (`core/llm/store.py`):**
   - Verify API keys are encrypted at rest via authenticated encryption (Fernet / AES-GCM, not base64/XOR) with clean key separation and `0600` file modes where persisted.
   - Verify `to_public_dict()` / `list_endpoints()` NEVER expose plaintext `api_key`, raw ciphertext, or sensitive `extra_headers` (`Authorization`, `x-api-key`, `api-key`).
2. **Zero Key Leakage in Errors, Logs, or URLs (`core/llm/adapters/*`, `core/llm/router.py`):**
   - Verify Gemini adapter does NOT leak API keys in logged URLs (prefer `x-goog-api-key` header over `?key=...` query param, or strictly strip `?key=` in all logs/exceptions).
   - Verify simulated HTTP 401/429/500 exceptions containing API keys, Bearer tokens, or `x-api-key` headers are scrubbed before logging or propagating to callers.
3. **Wire Fidelity & Failover Safety:**
   - Verify Anthropic adapter preserves prompt-cache `cache_control` breakpoints and thinking-block replay cleanly without allowing untrusted tool outputs to mutate system prompts or cache breakpoints.
   - Verify streaming failover does NOT duplicate emitted deltas/tool calls after output has started, and `400 Bad Request` does NOT silently fail over.
4. **Obsolete Vendor Removal & Clean Integration:**
   - Verify `agent/bedrock_adapter.py`, `agent/azure_identity_adapter.py`, `agent/codex_*.py` were cleanly handled with zero dangling imports.

---

## 2. Verification & Output Format
Run `./scripts/deify_check.sh` (using the Python environment with `httpx`/`cryptography` if needed) and report using the canonical `Codex Security Gate Sign-Off` block (`SECURITY-APPROVED` or `CHANGES-REQUIRED` with exact file/line findings).
