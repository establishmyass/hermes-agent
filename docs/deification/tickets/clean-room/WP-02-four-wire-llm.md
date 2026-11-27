# WP-02 — 4-Wire LLM Adapter Package & Failover Router (`core/llm/`)

> **Work Type:** Pure Python Library & Refactoring (Self-Contained Specification)  
> **Scope:** Build a clean, dependency-minimal `core/llm/` package supporting four native model wire protocols (`openai_chat`, `openai_responses`, `anthropic`, `gemini`), an endpoint/failover configuration store with encrypted secret hooks, and a clean dispatch seam for `run_agent.py` / `agent/`.

---

## 1. Branch & Scope
- **Base branch:** `deify/main` (after `WP-01` merges)
- **Working branch:** `deify/wp-02-four-wire-llm`
- **Allowed to create / modify:**
  - `core/__init__.py`
  - `core/llm/__init__.py`
  - `core/llm/types.py` (frozen dataclasses / wire models: `WireStyle`, `ProviderEndpoint`, `FailoverGroup`, `NormalizedRequest`, `NormalizedResponse`, `StreamEvent`, `UsageMetrics`)
  - `core/llm/store.py` (SQLite/JSON-backed endpoint & failover-group CRUD + `SecretCipher` protocol with default Fernet/AES-GCM implementation; masked read models so raw API keys never leak into serialized output)
  - `core/llm/adapters/openai_chat.py` (OpenAI Chat Completions compatible wire client over `httpx` / `openai`)
  - `core/llm/adapters/openai_responses.py` (OpenAI Responses API wire client)
  - `core/llm/adapters/anthropic.py` (Anthropic Messages native client preserving prompt-cache breakpoints and thinking-block replay; reuse `agent/anthropic_message_convert.py`, `agent/anthropic_thinking_policy.py`, `agent/anthropic_thinking_replay.py` where helpful)
  - `core/llm/adapters/gemini.py` (Google Gemini `generateContent` / `streamGenerateContent` native REST adapter over `httpx`)
  - `core/llm/router.py` (ordered failover across endpoints on HTTP 429 / 5xx / timeout / connection errors, circuit breaker cooldown, health-check `test_endpoint()` helper)
  - `agent/` integration shim wiring `core/llm/router.py` into turn dispatch while removing obsolete vendor-specific adapters (`agent/bedrock_adapter.py`, `agent/azure_identity_adapter.py`, `agent/codex_*.py`)
  - `tests/deification/test_wp02_four_wire_llm.py`
- **Out-of-Scope Paths (DO NOT MODIFY):**
  - `docs/`, `broker/`, `frontend/`, `deploy/`, `persistence/sqlite/`

---

## 2. Concrete Technical Requirements

### 2.1 Four Native Wire Styles
Support an explicit `Literal["openai_chat", "openai_responses", "anthropic", "gemini"]` enum:
1. **`openai_chat`**: Standard `/v1/chat/completions` (streaming SSE + non-streaming, tool calls, reasoning/usage extraction, custom `base_url` + optional extra headers).
2. **`openai_responses`**: Native `/v1/responses` (streaming SSE + non-streaming, tool calls, reasoning summaries, usage extraction).
3. **`anthropic`**: Native `/v1/messages` (streaming SSE + non-streaming, `cache_control` prompt-cache breakpoints preserved cleanly, thinking blocks preserved for multi-turn tool replay, `x-api-key` or `Authorization: Bearer` header selection).
4. **`gemini`**: Native Gemini `v1beta/models/{model}:generateContent` and `:streamGenerateContent?alt=sse` (system instruction, function declarations/calls/responses, multimodal image parts, usage metadata).

### 2.2 Provider Endpoint & Failover Store (`core/llm/store.py`)
- CRUD for `ProviderEndpoint`:
  - `id`, `name`, `wire_style`, `base_url`, `default_model`, `models: list[str]`, `api_key_ciphertext`, `extra_headers`, `timeout_sec`, `enabled`.
- **Masking Invariant:** `to_public_dict()` MUST return `api_key_hint` (e.g., last 4 chars or `"***"` if short) and NEVER return plaintext `api_key` or raw ciphertext.
- CRUD for `FailoverGroup`:
  - `id` (e.g. `"main"`, `"subagent"`, `"compression"`, `"vision"`), `ordered_targets: list[tuple[endpoint_id, model_name]]`, `cooldown_seconds: int = 60`.
- **Failover Router (`core/llm/router.py`):**
  - Attempts targets in declared order; automatically advances to next target on retryable errors (`429`, `500`, `502`, `503`, `504`, connect/read timeout) and marks the failed target in cooldown.
  - Does NOT fail over silently on `400 Bad Request` / malformed prompt errors (raises typed `NonRetryableProviderError`).
  - `test_endpoint(endpoint_id, model=None)` sends a minimal ping/models check and returns `{ok, latency_ms, wire_style, error}`.
  - Sanitizes all exception messages so API keys / `Authorization` headers are stripped before logging or returning errors.

### 2.3 Clean Extension Point for Optional Provider Plugins
Expose a lightweight registry table `register_wire_adapter(name: str, adapter_cls)` so future external packages can plug in additional custom wire protocols without editing `core/llm/router.py`.

---

## 3. Required Tests & Verification
Create `tests/deification/test_wp02_four_wire_llm.py` using synthetic HTTP mocks (`httpx.MockTransport` or stdlib mocks — zero live network calls!):
1. Round-trip request/response + tool-call parsing tests for all 4 wire styles (`openai_chat`, `openai_responses`, `anthropic`, `gemini`), including Anthropic `cache_control` preservation and thinking-block round-trip.
2. Failover test: Target 1 returns HTTP `429`, router automatically succeeds on Target 2 and places Target 1 into cooldown.
3. Non-retryable `400` test: router stops immediately and surfaces typed error without burning fallback targets.
4. Secret masking test: `store.list_endpoints()` and formatted error strings contain ZERO occurrences of synthetic test key `"sk-test-secret-9999"`.
5. `scripts/deify_check.sh` passes completely.
