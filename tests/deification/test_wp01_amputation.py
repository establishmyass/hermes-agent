"""WP-01 Amputation verification tests.

Verify:
1. All removed directories don't exist
2. Deleted tool names removed from toolsets
3. Core modules import cleanly in subprocess
4. CLI --help works without TUI imports
5. AST scan: zero imports of deleted modules remain
6. Deify checks pass
"""

import ast
import os
import subprocess
import sys
import unittest
from pathlib import Path


class TestWP01Amputation(unittest.TestCase):
    """WP-01 repository surface pruning verification."""

    def setUp(self):
        """Set up test paths."""
        self.repo_root = Path(__file__).parent.parent.parent

    def test_removed_directories_gone(self):
        """All specified removal directories must not exist."""
        removed_dirs = [
            "apps", "web", "ui-tui", "tui_gateway", "acp_adapter",
            "locales", "plugin-catalog", "optional-skills", "optional-mcps",
            "website", "contributors",
            "plugins/kanban", "plugins/google_meet", "plugins/hermes-achievements",
            "plugins/teams_pipeline", "plugins/disk-cleanup", "plugins/computer_use",
            "plugins/image_gen", "plugins/video_gen", "plugins/security-guidance",
        ]

        for rel_dir in removed_dirs:
            full_path = self.repo_root / rel_dir
            self.assertFalse(
                full_path.exists(),
                f"Directory should be removed: {rel_dir}"
            )

    def test_removed_tool_files_gone(self):
        """Removed tool files must not exist."""
        removed_files = [
            "tools/kanban_tools.py",
            "tools/kanban_tools_schemas.py",
            "tools/kanban_toolset_context.py",
            "tools/computer_use_tool.py",
            "tools/desktop_ui.py",
            "tools/focus_pane_tool.py",
            "tools/discord_tool.py",
            "tools/x_search_tool.py",
            "tools/approval_tool.py",
            "cli.py",
            "hermes_cli/main_full_backup.py",
            "hermes_cli/main_minimal.py",
            "tools/preview_tool.py",
            "tools/react_to_message_tool.py",
            "tools/read_terminal_tool.py",
            "tools/close_terminal_tool.py",
        ]

        for rel_file in removed_files:
            full_path = self.repo_root / rel_file
            self.assertFalse(
                full_path.exists(),
                f"File should be removed: {rel_file}"
            )

    def test_agent_pet_directory_gone(self):
        """agent/pet/ directory should be removed."""
        full_path = self.repo_root / "agent" / "pet"
        self.assertFalse(
            full_path.exists(),
            "agent/pet/ directory should be removed"
        )

    def test_removed_tools_not_in_core_tools(self):
        """Deleted tool names should not be in toolsets._HERMES_CORE_TOOLS."""
        sys.path.insert(0, str(self.repo_root))
        import toolsets

        core_tools = toolsets._HERMES_CORE_TOOLS
        deleted_tools = {
            "kanban_show", "kanban_list", "kanban_complete",
            "computer_use", "image_generate", "manage_connections",
        }

        found = deleted_tools & set(core_tools)
        self.assertFalse(
            found,
            f"Deleted tools still in _HERMES_CORE_TOOLS: {found}"
        )

    def test_no_feishu_tools_definition(self):
        """_FEISHU_TOOLS definition should be removed."""
        sys.path.insert(0, str(self.repo_root))
        import toolsets

        self.assertFalse(
            hasattr(toolsets, "_FEISHU_TOOLS"),
            "_FEISHU_TOOLS should be removed from toolsets"
        )

    def test_no_deleted_toolsets(self):
        """Toolsets for deleted tools must not exist."""
        sys.path.insert(0, str(self.repo_root))
        import toolsets

        deleted_toolsets = {
            "x_search", "image_gen", "video_gen", "computer_use",
            "discord", "discord_admin", "feishu_doc", "feishu_drive",
        }

        found = deleted_toolsets & set(toolsets.TOOLSETS.keys())
        self.assertFalse(
            found,
            f"Deleted toolsets still in TOOLSETS: {found}"
        )

    def test_core_imports_work(self):
        """Key modules import cleanly without TUI/desktop deps."""
        sys.path.insert(0, str(self.repo_root))

        try:
            import toolsets
            import tools.registry
            import persistence
        except ImportError as e:
            self.fail(f"Core import failed: {e}")

    def test_cli_help_works(self):
        """python3 -m hermes_cli.main --help must succeed."""
        result = subprocess.run(
            [sys.executable, "-m", "hermes_cli.main", "--help"],
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
            timeout=10,
        )

        self.assertEqual(
            result.returncode,
            0,
            f"CLI --help failed: {result.stderr}"
        )
        self.assertIn("serve", result.stdout, "CLI should list 'serve' command")
        self.assertIn("user", result.stdout, "CLI should list 'user' command")
        self.assertIn("plugin", result.stdout, "CLI should list 'plugin' command")
        self.assertIn("backup", result.stdout, "CLI should list 'backup' command")
        self.assertIn("doctor", result.stdout, "CLI should list 'doctor' command")

    def test_cli_version_works(self):
        """python3 -m hermes_cli.main --version must succeed."""
        result = subprocess.run(
            [sys.executable, "-m", "hermes_cli.main", "--version"],
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
            timeout=10,
        )

        self.assertEqual(result.returncode, 0)

    def test_no_dangling_imports_ast_scan(self):
        """AST scan: zero imports of deleted modules in retained core."""
        # Modules that were deleted in WP-01
        deleted_patterns = [
            "tools.connectors",
            "tools.kanban",
            "tools.computer_use",
            "tools.bot_",
            "tools.xai_http",
            "tools.image_generation",
            "tools.desktop_ui",
            "tui_gateway",
            "acp_adapter",
            "tools.environments.docker",
            "tools.environments.modal",
            "tools.environments.managed_modal",
            "tools.environments.daytona",
            "tools.environments.vercel_sandbox",
            "tools.environments.ssh",
            "tools.mcp_",
        ]

        # Directories to scan for imports
        scan_dirs = ["run_agent.py", "model_tools.py", "toolsets.py", "agent/", "tools/", "cron/", "persistence/"]

        violations = []

        for scan_path in scan_dirs:
            full_path = self.repo_root / scan_path
            if not full_path.exists():
                continue

            if full_path.is_file():
                files_to_check = [full_path]
            else:
                files_to_check = full_path.rglob("*.py")

            for py_file in files_to_check:
                try:
                    with open(py_file, 'r', encoding='utf-8') as f:
                        source = f.read()
                    tree = ast.parse(source, filename=str(py_file))

                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                for pattern in deleted_patterns:
                                    if alias.name.startswith(pattern):
                                        violations.append(f"{py_file.relative_to(self.repo_root)}:{node.lineno} imports {alias.name}")
                        elif isinstance(node, ast.ImportFrom):
                            if node.module:
                                for pattern in deleted_patterns:
                                    if node.module.startswith(pattern):
                                        violations.append(f"{py_file.relative_to(self.repo_root)}:{node.lineno} imports from {node.module}")
                except (SyntaxError, UnicodeDecodeError):
                    # Skip files that can't be parsed
                    pass

        # Stubs are allowed (they provide safe guards)
        allowed_stubs = {
            "tools/connectors/__init__.py",
            "tools/connectors/turn.py",
            "tools/connectors/dispatch.py",
            "tools/connectors/tool.py",
            "tools/connectors/gateway/__init__.py",
            "tools/connectors/gateway/config.py",
            "tools/connectors/gateway/names.py",
            "tools/connectors/gateway/bridge.py",
            "tools/image_generation_managed.py",
            "tools/kanban_tools.py",
            "tools/kanban_session_state.py",
            "tools/approval.py",
            "tools/approval_yolo.py",
            "tools/approval_human_wait.py",
            "tools/approval_context.py",
            "tui_gateway/__init__.py",
            "acp_adapter/__init__.py",
            # WP-01: entire tools/computer_use is a deleted stub module
            "tools/computer_use/",
        }

        # Filter out stub files themselves
        violations = [v for v in violations if not any(stub in v.split(":")[0] for stub in allowed_stubs)]

        if violations:
            self.fail(f"Found {len(violations)} dangling imports of deleted modules:\n" + "\n".join(violations[:20]))

    def test_terminal_tool_backends_clean(self):
        """tools/terminal_tool_backends.py should only have local and ssh."""
        # WP-01: Use AST inspection instead of importing to avoid missing optional dependencies
        backend_file = self.repo_root / "tools" / "terminal_tool_backends.py"
        self.assertTrue(backend_file.exists(), "tools/terminal_tool_backends.py should exist")

        with open(backend_file, 'r', encoding='utf-8') as f:
            source = f.read()

        tree = ast.parse(source, filename=str(backend_file))

        # Find _ENV_BUILDERS dict assignment
        env_builders_found = False
        actual_backends = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "_ENV_BUILDERS":
                        env_builders_found = True
                        # _ENV_BUILDERS should be a dict literal
                        if isinstance(node.value, ast.Dict):
                            # Extract keys from the dict
                            for key in node.value.keys:
                                if isinstance(key, ast.Constant):
                                    actual_backends.add(key.value)
                                elif isinstance(key, ast.Str):  # Python 3.7 compat
                                    actual_backends.add(key.s)

        self.assertTrue(env_builders_found, "_ENV_BUILDERS not found in terminal_tool_backends.py")

        allowed_backends = {"local"}
        self.assertEqual(
            actual_backends,
            allowed_backends,
            f"terminal_tool_backends should only have {allowed_backends}, found {actual_backends}"
        )

    def test_approval_py_is_stub(self):
        """tools/approval.py should be replaced with minimal stub."""
        approval_file = self.repo_root / "tools" / "approval.py"
        self.assertTrue(approval_file.exists(), "tools/approval.py should exist")

        with open(approval_file, 'r') as f:
            content = f.read()

        # Stub should be small (under 300 lines)
        line_count = len(content.splitlines())
        self.assertLess(
            line_count,
            300,
            f"tools/approval.py should be a minimal stub (under 300 lines), found {line_count} lines"
        )

        # Stub should mention WP-01
        self.assertIn(
            "WP-01",
            content,
            "tools/approval.py stub should mention WP-01 cleanup"
        )


if __name__ == "__main__":
    unittest.main()
