# WP-01 — Repository Surface Pruning & Slim CLI Refactor

> **Work Type:** Pure Code Refactoring (Self-Contained Specification)  
> **Scope:** Remove unused UI/platform/tool directories from this Python codebase, repair broken imports in the retained core packages, and simplify `hermes_cli/main.py` into a minimal subcommand CLI.

---

## 1. Branch & Scope
- **Base branch:** `deify/main`
- **Working branch:** `deify/wp-01-amputation`

### Directories to Remove Completely
- `apps/`
- `web/`
- `ui-tui/`
- `tui_gateway/`
- `acp_adapter/`
- `locales/`
- `plugin-catalog/`
- `optional-skills/`
- `optional-mcps/`
- `website/`
- `contributors/`
- `plugins/kanban/`
- `plugins/google_meet/`
- `plugins/hermes-achievements/`
- `plugins/teams_pipeline/`
- `plugins/disk-cleanup/`
- `plugins/computer_use/`
- `plugins/image_gen/`
- `plugins/video_gen/`
- `plugins/security-guidance/`
- All subdirectories under `plugins/platforms/*` (retain an empty `plugins/platforms/__init__.py` stub only if imported by retained code)
- All subdirectories under `plugins/model-providers/*` (retain only minimal package stub if imported by retained code)

### Files & Tool Subtrees to Remove
- `tools/kanban_tools.py`, `tools/kanban_tools_schemas.py`, `tools/kanban_toolset_context.py`, `gateway/kanban_watchers*.py`
- `tools/computer_use/`, `tools/computer_use_tool.py`
- `tools/bot_desktop/`, `tools/bot_mode_*.py`, `tools/bot_relay.py`
- `tools/desktop_ui.py`, `tools/focus_pane_tool.py`, `tools/*_preview_tool.py`, `tools/read_window_*.py`, `tools/tour_tool.py`, `tools/tip_tool.py`
- `tools/discord_tool.py`, `tools/feishu_*.py`, `tools/image_generation_*.py`, `tools/video_generation_tool.py`, `tools/xai_*.py`, `tools/x_search_tool.py`, `tools/connectors/`
- `tools/environments/daytona.py`, `tools/environments/modal.py`, `tools/environments/managed_modal.py`, `tools/environments/vercel_sandbox.py`, `tools/environments/docker.py`
- `tools/approval_*.py` (remove legacy interactive CLI command-approval regex modules; replace any call site in retained `tools/terminal_tool*.py` or `agent/` with a clean no-op pass-through hook function so callers keep working cleanly without adding new regex blocklists)
- `cli.py` and `hermes_cli/cli_*_mixin.py` (interactive REPL / curses / TUI mixins)

### Files Explicitly Retained (DO NOT DELETE OR BREAK)
- `run_agent.py`, `model_tools.py`, `toolsets.py`
- `agent/turn_*.py`, `agent/prompt_*.py`, `agent/context_*.py`, `agent/memory_*.py`, `agent/session_*.py`, `agent/model_metadata*.py`
- `persistence/` (keep SQLite WAL layer intact; only fix broken imports if any)
- `cron/`
- `tools/registry.py`, `tools/file_*`, `tools/terminal_tool*`, `tools/process_registry*`, `tools/environments/base*.py`, `tools/environments/local*.py`, `tools/environments/fd_wait.py`, `tools/environments/streams.py`, `tools/environments/path_utils.py`, `tools/environments/sandbox_scope.py`
- `tools/browser_*`, `tools/web_tools*`, `tools/vision_tools*`, `tools/tts_*`, `tools/transcription_*`, `tools/memory_tool*`, `tools/cronjob_tools.py`, `tools/delegate_tool*`, `tools/async_delegation*`
- `tools/mcp_*.py` and `tools/environments/ssh.py` (retained for a later refactoring ticket)
- `hermes_cli/plugin_host.py`, `hermes_cli/plugin_host_child.py`, `hermes_cli/plugin_host_wire.py`

### Out-of-Scope Paths (DO NOT MODIFY)
- `docs/`
- `broker/` (if present)
- `frontend/` (if present)
- `deploy/` (if present)

---

## 2. Behavioral Requirements
1. **Clean Import Graph:** Importing `run_agent`, `model_tools`, `toolsets`, `tools.registry`, `persistence`, `cron`, and `hermes_cli.main` in a clean Python process (`env -i PATH=... python3 -c ...`) must succeed with zero `ImportError` / `ModuleNotFoundError`.
2. **Toolset Cleanup (`toolsets.py`):** Remove deleted tool names (`kanban_*`, `computer_use`, `image_generate`, `manage_connections`, desktop/preview/feishu/discord tools) from `_HERMES_CORE_TOOLS` and `TOOLSETS`.
3. **Preserve Subprocess Env Scrubbing:** Keep existing subprocess environment sanitization inside `tools/environments/local.py` intact when removing `tools/approval_*.py`. Do not introduce replacement command regex filters.
4. **Minimal Admin CLI (`hermes_cli/main.py`):** Replace REPL/TUI dispatch with a clean `argparse` subcommand router supporting:
   - `serve`
   - `user`
   - `plugin`
   - `backup`
   - `doctor`
   - `--version`
   Subcommands whose underlying backend handlers will be wired in later tickets may print a clean structured stub message and exit `0` (or delegate to existing retained handlers where already present). Running `python3 -m hermes_cli.main --help` must exit `0` quickly without importing TUI, curses, or desktop modules.
5. **Prune Orphaned Dependencies (`pyproject.toml`):** Remove dependencies used solely by deleted interactive/TUI/Windows-PTY surfaces (e.g., `prompt_toolkit`, `ptyprocess`, `pywinpty`) while keeping all core runtime dependencies intact.

---

## 3. Required Tests & Verification
Create `tests/deification/test_wp01_amputation.py` (using stdlib `unittest`, runnable under both `pytest` and `unittest`) asserting:
1. All removed top-level directories (`apps`, `web`, `ui-tui`, `tui_gateway`, `acp_adapter`, `locales`, `plugin-catalog`, `optional-skills`, `optional-mcps`, `plugins/kanban`) do not exist.
2. `toolsets._HERMES_CORE_TOOLS` contains no `kanban_*`, `computer_use`, `image_generate`, or `manage_connections` entries.
3. `toolsets`, `tools.registry`, `persistence`, and `hermes_cli.main` import cleanly in a fresh subprocess with minimal environment.
4. `python3 -m hermes_cli.main --help` exits with code `0` and displays `serve`, `user`, `plugin`, `backup`, and `doctor`.
5. Run `scripts/deify_check.sh` and confirm all active checks pass.

---

## 4. Handoff Summary Format
When finished, provide a concise summary listing:
- Total directories/files removed
- Any lightweight compatibility stubs left for subsequent refactoring tickets
- Verification output from `scripts/deify_check.sh`
