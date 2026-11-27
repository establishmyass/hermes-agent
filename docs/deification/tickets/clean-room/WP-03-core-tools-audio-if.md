# WP-03 — Core ~14-Tool Consolidation & Pluggable Audio/External-RPC Interfaces

> **Work Type:** Pure Python Toolset Consolidation & Interface Cleanup (Self-Contained Specification)  
> **Scope:** Slim `toolsets.py` to the canonical core toolset, unify TTS and ASR behind clean pluggable provider ABCs (with an OpenAI-compatible HTTP sidecar backend for each), define a clean mockable `SystemControlClient` protocol for an external local control tool, and verify subprocess env scrubbing stays intact.

---

## 1. Branch & Scope
- **Base branch:** `deify/main` (after `WP-01` merges)
- **Working branch:** `deify/wp-03-core-tools`
- **Allowed to create / modify:**
  - `toolsets.py`
  - `model_tools.py` (remove dead cross-reference blocks for deleted tools)
  - `tools/audio_http_providers.py` (clean HTTP-compatible `TTSProvider` & `TranscriptionProvider` backends targeting configurable local/remote `/v1/audio/speech` and `/v1/audio/transcriptions` endpoints)
  - `tools/asr_tool.py` (first-class `asr_transcribe` model tool wrapping `agent/transcription_provider.py` + `tools/transcription_tools.py`)
  - `tools/system_control_tool.py` (defines a clean `SystemControlClient` `Protocol`, registers the `vps_control` tool schema, and ships a default stub/unavailable client until wired to the real RPC transport in a later ticket)
  - `tools/tts_tool.py`, `tools/transcription_tools.py`, `tools/file_tools_paths.py`, `tools/environments/local.py` (workspace root enforcement & env scrubbing hygiene)
  - `tests/deification/test_wp03_core_tools.py`
- **Out-of-Scope Paths (DO NOT MODIFY):**
  - `docs/`, `broker/`, `frontend/`, `deploy/`, `persistence/sqlite/`

---

## 2. Concrete Technical Requirements

### 2.1 Canonical Core Toolset (`toolsets.py`)
`_HERMES_CORE_TOOLS` MUST resolve cleanly to ONLY these core tools:
1. Shell & Process: `terminal`, `process_manage`
2. File Ops: `read_file`, `write_file`, `patch`, `search_files`
3. Browser: `browser_exec`, `browser_cdp`, `browser_dialog`
4. Web Search: `web_search`, `web_extract`
5. Vision: `vision_analyze`
6. Voice: `text_to_speech` (or alias `tts_speak`), `asr_transcribe`
7. Memory & History: `memory`, `session_search`
8. Automation & Delegation: `cronjob_manage`, `delegate_task`
9. External Control Stub: `vps_control` (service-gated via `check_fn` so it exposes cleanly when a `SystemControlClient` is bound)

Verify zero legacy tools (`kanban_*`, `computer_use`, `image_generate`, `manage_connections`, `clarify`, `todo_list`, `execute_code`, `browser_vault`) remain in `_HERMES_CORE_TOOLS`.

### 2.2 Clean Audio Provider Layer (TTS & ASR)
- Reuse existing `agent/tts_provider.py::TTSProvider` and `agent/transcription_provider.py::TranscriptionProvider` ABCs.
- Implement `HttpOpenAICompatibleTTSProvider` and `HttpOpenAICompatibleASRProvider` in `tools/audio_http_providers.py`:
  - Configurable `base_url`, optional `api_key` (read strictly from server config/secret scope, never exposed to client payloads), `model`, `timeout_sec`, and max file size cap (`25 MiB` default).
  - Supports both local HTTP audio containers and remote OpenAI-compatible endpoints interchangeably.
- Expose clean `asr_transcribe` tool in `tools/asr_tool.py` returning standard JSON envelope `{success, transcript, provider, error?}` and validating file existence + workspace containment + size limit.

### 2.3 Path Containment & Subprocess Env Scrubbing
- Ensure file tools (`read_file`, `write_file`, `patch`, `search_files`) canonicalize paths via `os.path.realpath` and reject traversal (`..`), absolute paths outside an active workspace root when `workspace_root` is bound, and symlink escapes pointing outside `workspace_root`.
- Verify `tools/environments/local.py::build_subprocess_env` uses an allowlisted environment and strips server secrets (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `AUTH_SECRET`, `DB_ENCRYPTION_KEY`, etc.) before spawning child shells.
- Confirm zero shell command-regex blocklists are introduced.

### 2.4 `SystemControlClient` Protocol (`tools/system_control_tool.py`)
Define a pure Python `Protocol`:
```python
class SystemControlClient(Protocol):
    def invoke(
        self,
        method: str,
        params: dict[str, Any],
        *,
        actor_user_id: str,
        actor_role: str,
        workspace_id: str,
        approval_id: str | None = None,
    ) -> dict[str, Any]: ...
```
Register the `vps_control` tool delegating to the configured client (returning a clean JSON error if no client is configured).

---

## 3. Required Tests & Verification
Create `tests/deification/test_wp03_core_tools.py` using synthetic temp directories and mock HTTP transports:
1. `_HERMES_CORE_TOOLS` matches the exact consolidated core set (no deleted/legacy tools present).
2. `HttpOpenAICompatibleASRProvider` and `HttpOpenAICompatibleTTSProvider` round-trip cleanly against mock HTTP responses, reject oversized files (`> max_bytes`), and never echo secret tokens in error strings.
3. Workspace path containment test: `../escape.txt` and symlink-to-outside-file are rejected when `workspace_root` is set.
4. Subprocess env scrub test: `build_subprocess_env` strips synthetic `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AUTH_SECRET`, and `DB_ENCRYPTION_KEY` from child env.
5. `vps_control` tool dispatches cleanly to an injected fake `SystemControlClient` and fails cleanly when unbound.
6. `scripts/deify_check.sh` passes completely.
