"""G-PLG-2 adversarial security & lifecycle tests for Gated Creator Mode and Ephemeral Sandbox."""

from __future__ import annotations

import json
from pathlib import Path
from textwrap import dedent

import pytest

from core.kernel.bus import ServiceKernel
from core.kernel.creator import CreatorManager
from core.kernel.loader import PluginLoader
from tools.creator_tool import bind_creator_actor, set_creator_manager
from tools.registry import registry


def _manifest(
    plugin_id: str = "demo.creator",
    *,
    tier: str = "isolated",
    secrets: list[str] | None = None,
    network_egress: list[str] | None = None,
    workspace_fs: str = "none",
    external_control: str = "none",
    ui_widget: str = "none",
    routes: list[str] | None = None,
) -> str:
    return dedent(f"""\
        id: "{plugin_id}"
        version: "1.0.0"
        name: "Demo Creator Plugin"
        tier: "{tier}"
        entry: "plugin:apply"
        permissions:
          secrets: {json.dumps(secrets or [])}
          network_egress: {json.dumps(network_egress or ["none"])}
          workspace_fs: "{workspace_fs}"
          external_control: "{external_control}"
          ui_widget: "{ui_widget}"
          routes: {json.dumps(routes or [])}
    """)


_VALID_PLUGIN_PY = dedent("""\
    from core.kernel.types import ToolSpec

    def apply(ctx):
        ctx.register_tool(ToolSpec("creator_ping", "Ping tool", {"type": "object"}, lambda args: {"pong": True}))
""")


def test_staging_traversal_and_symlink_escapes_rejected(tmp_path: Path):
    mgr = CreatorManager(tmp_path)
    with pytest.raises(PermissionError):
        mgr.stage_plugin("../active/evil", "v1", {"plugin.yaml": _manifest()})
    with pytest.raises(PermissionError):
        mgr.stage_plugin("demo.ok", "../escape", {"plugin.yaml": _manifest("demo.ok")})
    with pytest.raises(PermissionError):
        mgr.stage_plugin("demo.ok", "v1", {"../../active/evil.py": "print('pwn')"})
    with pytest.raises(PermissionError):
        mgr.stage_plugin("demo.ok", "v1", {"/etc/passwd": "nope"})


def test_sandbox_catches_broken_apply_timeout_memory_network_and_leaked_thread(tmp_path: Path):
    mgr = CreatorManager(tmp_path)

    # 1. Broken apply()
    mgr.stage_plugin(
        "demo.broken",
        "r1",
        {
            "plugin.yaml": _manifest("demo.broken"),
            "plugin.py": "def apply(ctx):\n    raise RuntimeError('boom')\n",
        },
    )
    rec = mgr.test_stage("demo.broken", "r1")
    assert rec.sandbox_report is not None and not rec.sandbox_report.passed
    assert any("boom" in e for e in rec.sandbox_report.errors)

    # 2. Infinite loop hits wall-clock timeout & kills process group cleanly
    mgr.stage_plugin(
        "demo.hang",
        "r1",
        {
            "plugin.yaml": _manifest("demo.hang"),
            "plugin.py": "import time\ndef apply(ctx):\n    while True:\n        time.sleep(0.1)\n",
        },
    )
    rec_hang = mgr.test_stage("demo.hang", "r1", timeout_sec=1.0)
    assert rec_hang.sandbox_report is not None and not rec_hang.sandbox_report.passed
    assert any("timed out" in e.lower() for e in rec_hang.sandbox_report.errors)

    # 3. Excessive memory allocation exceeds 256 MiB RLIMIT_AS
    mgr.stage_plugin(
        "demo.oom",
        "r1",
        {
            "plugin.yaml": _manifest("demo.oom"),
            "plugin.py": "def apply(ctx):\n    _ = bytearray(300 * 1024 * 1024)\n",
        },
    )
    rec_oom = mgr.test_stage("demo.oom", "r1", memory_limit_mb=128)
    assert rec_oom.sandbox_report is not None and not rec_oom.sandbox_report.passed

    # 4. Network egress attempt inside sandbox fails closed
    mgr.stage_plugin(
        "demo.net",
        "r1",
        {
            "plugin.yaml": _manifest("demo.net"),
            "plugin.py": "import socket\ndef apply(ctx):\n    socket.socket()\n",
        },
    )
    rec_net = mgr.test_stage("demo.net", "r1")
    assert rec_net.sandbox_report is not None and not rec_net.sandbox_report.passed
    assert any("Network egress is disabled" in e for e in rec_net.sandbox_report.errors)

    # 5. Leaked non-daemon thread detected after unmount/dispose
    mgr.stage_plugin(
        "demo.leak",
        "r1",
        {
            "plugin.yaml": _manifest("demo.leak"),
            "plugin.py": dedent("""\
                import threading, time
                def apply(ctx):
                    t = threading.Thread(target=lambda: time.sleep(0.4), daemon=False)
                    t.start()
            """),
        },
    )
    rec_leak = mgr.test_stage("demo.leak", "r1", timeout_sec=5.0)
    assert rec_leak.sandbox_report is not None and not rec_leak.sandbox_report.passed
    assert any("Leaked non-daemon threads" in e for e in rec_leak.sandbox_report.errors)


def test_zero_privilege_default_vs_owner_auto_approve_and_toctou_block(tmp_path: Path):
    kernel = ServiceKernel()
    loader = PluginLoader(kernel, sandbox_mode="container_subprocess")
    mgr = CreatorManager(tmp_path, loader=loader)

    try:
        mgr.stage_plugin(
            "demo.clean",
            "v1",
            {
                "plugin.yaml": _manifest("demo.clean"),
                "plugin.py": _VALID_PLUGIN_PY,
                "test_smoke.py": dedent("""\
                    import unittest
                    class Smoke(unittest.TestCase):
                        def test_ok(self):
                            self.assertEqual(2 + 2, 4)
                """),
            },
        )
        tested = mgr.test_stage("demo.clean", "v1")
        assert tested.sandbox_report is not None and tested.sandbox_report.passed
        assert tested.sandbox_report.tools_registered == ("creator_ping",)
        assert tested.auto_approve_eligible is True

        # Default submit queues for Owner approval (does NOT auto-promote)
        pending = mgr.submit_for_approval("demo.clean", "v1", auto_approve_authorized_by_owner=False, actor_role="member")
        assert pending.status == "pending_approval"
        assert kernel.get_tool("creator_ping") is None

        # Member CANNOT authorize auto-approve or manually approve
        with pytest.raises(PermissionError):
            mgr.submit_for_approval("demo.clean", "v1", auto_approve_authorized_by_owner=True, actor_role="member")
        with pytest.raises(PermissionError):
            mgr.approve_stage("demo.clean", "v1", actor_role="member")

        # TOCTOU attack: mutate staged code AFTER sandbox test passed → promotion MUST fail closed!
        (tested.staged_dir / "plugin.py").write_text(_VALID_PLUGIN_PY + "\n# tampered\n")
        with pytest.raises(PermissionError, match="changed after sandbox verification"):
            mgr.approve_stage("demo.clean", "v1", actor_role="owner")

        # Re-test clean revision → Owner-authorized auto-approve promotes & hot-loads cleanly!
        mgr.test_stage("demo.clean", "v1")
        promoted = mgr.submit_for_approval(
            "demo.clean", "v1", auto_approve_authorized_by_owner=True, actor_role="owner"
        )
        assert promoted.status == "promoted"
        assert kernel.get_tool("creator_ping") is not None
        assert kernel.get_tool("creator_ping").handler({}) == {"pong": True}
    finally:
        if "demo.clean" in loader._hosts:
            loader.unmount("demo.clean")


@pytest.mark.parametrize(
    "case_name,manifest_kwargs",
    [
        ("secrets", {"secrets": ["PLUGIN_API_KEY"]}),
        ("network", {"network_egress": ["*"]}),
        ("broker", {"external_control": "tier0"}),
        ("workspace_rw", {"workspace_fs": "rw"}),
        ("iframe", {"ui_widget": "sandboxed_iframe"}),
        ("routes", {"routes": ["/api/plugins/demo.esc/hook"]}),
    ],
)
def test_self_approval_escalation_lock_blocks_auto_approve(tmp_path: Path, case_name: str, manifest_kwargs: dict):
    mgr = CreatorManager(tmp_path)
    pid = f"demo.esc.{case_name}".replace("_", "-")
    if "routes" in manifest_kwargs:
        manifest_kwargs = {"routes": [f"/api/plugins/{pid}/hook"]}
    mgr.stage_plugin(pid, "v1", {"plugin.yaml": _manifest(pid, **manifest_kwargs), "plugin.py": _VALID_PLUGIN_PY})
    tested = mgr.test_stage(pid, "v1")
    assert tested.sandbox_report is not None and tested.sandbox_report.passed
    assert tested.auto_approve_eligible is False
    assert len(tested.escalation_reasons) >= 1

    # Even with Owner auto-approve ON, elevated plugin MUST halt in pending_approval!
    submitted = mgr.submit_for_approval(pid, "v1", auto_approve_authorized_by_owner=True, actor_role="owner")
    assert submitted.status == "pending_approval"


def test_tier_kernel_hard_rejected_and_creator_tools_roundtrip(tmp_path: Path):
    mgr = CreatorManager(tmp_path)
    mgr.stage_plugin(
        "demo.kernel",
        "v1",
        {"plugin.yaml": _manifest("demo.kernel", tier="kernel"), "plugin.py": _VALID_PLUGIN_PY},
    )
    with pytest.raises(PermissionError, match="tier: kernel"):
        mgr.test_stage("demo.kernel", "v1")

    # Test agent-callable tools via registry
    set_creator_manager(mgr)
    try:
        with bind_creator_actor(actor_user_id="u1", actor_role="owner", auto_approve_authorized=True):
            st = json.loads(
                registry.dispatch(
                    "plugin_create_stage",
                    {
                        "plugin_id": "demo.via.tool",
                        "rev": "r1",
                        "files": {"plugin.yaml": _manifest("demo.via.tool"), "plugin.py": _VALID_PLUGIN_PY},
                    },
                )
            )
            assert st["status"] == "staged"
            ts = json.loads(registry.dispatch("plugin_test_stage", {"plugin_id": "demo.via.tool", "rev": "r1"}))
            assert ts["sandbox_report"]["passed"] is True
            sub = json.loads(
                registry.dispatch("plugin_submit_for_approval", {"plugin_id": "demo.via.tool", "rev": "r1"})
            )
            assert sub["status"] == "promoted"
    finally:
        set_creator_manager(None)
