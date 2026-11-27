"""WP-00 baseline contract & clean-room privacy hygiene tests for the Deification fork.

Stdlib-only (runs under both pytest and unittest) so WP-00 verification works
both in the main integration tree and inside stripped clean-room snapshots
(where docs/deification/ is intentionally absent).
"""

from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCS_DIR = REPO_ROOT / "docs" / "deification"
CLEAN_ROOM_DIR = DOCS_DIR / "tickets" / "clean-room"

# Terms that must NEVER appear inside outsourced clean-room tickets handed to Claude Code.
_FORBIDDEN_CLEAN_ROOM_PATTERNS = (
    r"01-ARCHITECTURE\.md",
    r"02-CONTRACTS\.md",
    r"03-PIPELINE-ROADMAP\.md",
    r"04-SECURITY-AUDIT-GATES\.md",
    r"\bpentest",
    r"\bvulnerabilit",
    r"\bhost\s+broker\b",
    r"broker\.sock",
    r"\bpasskey\b",
    r"\bwebauthn\b",
    r"\bcodex\b",
    r"\bantigravity\b",
    r"\bvps\b",
    r"\btailscale\b",
    r"\bcaddy\b",
)


class DeificationBaselineTest(unittest.TestCase):
    @unittest.skipUnless(DOCS_DIR.is_dir(), "docs/deification intentionally absent in clean-room snapshot")
    def test_canonical_blueprint_docs_exist(self) -> None:
        required = [
            "01-ARCHITECTURE.md",
            "02-CONTRACTS.md",
            "03-PIPELINE-ROADMAP.md",
            "04-SECURITY-AUDIT-GATES.md",
        ]
        for filename in required:
            path = DOCS_DIR / filename
            self.assertTrue(path.is_file(), f"Missing canonical doc: {path}")
            self.assertGreater(path.stat().st_size, 500, f"Doc looks empty: {path}")

    @unittest.skipUnless(DOCS_DIR.is_dir(), "docs/deification intentionally absent in clean-room snapshot")
    def test_contracts_cover_all_four_subsystems(self) -> None:
        contracts = (DOCS_DIR / "02-CONTRACTS.md").read_text(encoding="utf-8")
        for heading in (
            "## Contract A",
            "## Contract B",
            "## Contract C",
            "## Contract D",
        ):
            self.assertIn(heading, contracts)

    def test_check_and_dispatch_scripts_present(self) -> None:
        for rel in ("scripts/deify_check.sh", "scripts/dispatch_lane.sh"):
            script = REPO_ROOT / rel
            self.assertTrue(script.is_file(), f"Missing pipeline script: {script}")

    @unittest.skipUnless(DOCS_DIR.is_dir(), "docs/deification intentionally absent in clean-room snapshot")
    def test_wave1_and_wave2_handoff_tickets_exist(self) -> None:
        tickets_dir = DOCS_DIR / "tickets"
        required = (
            tickets_dir / "clean-room" / "WP-01-amputation.md",
            tickets_dir / "clean-room" / "WP-02-four-wire-llm.md",
            tickets_dir / "clean-room" / "WP-03-core-tools-audio-if.md",
            tickets_dir / "clean-room" / "WP-07-sqlite-workspaces-usage.md",
            tickets_dir / "clean-room" / "WP-09-cordis-plugin-bus.md",
            tickets_dir / "WP-04-rootless-container-egress.md",
            tickets_dir / "WP-05-go-broker-core.md",
            tickets_dir / "WP-06-go-broker-tier2-auth.md",
            tickets_dir / "WP-08-hardened-fastapi-server.md",
            tickets_dir / "CODEX-G-BRK-1-review.md",
        )
        for path in required:
            self.assertTrue(path.is_file(), f"Missing pipeline ticket: {path}")
            self.assertGreater(path.stat().st_size, 500, f"Ticket looks empty: {path}")

    @unittest.skipUnless(DOCS_DIR.is_dir(), "docs/deification intentionally absent in clean-room snapshot")
    def test_clean_room_tickets_contain_no_sensitive_or_architecture_context(self) -> None:
        self.assertTrue(CLEAN_ROOM_DIR.is_dir(), "Missing clean-room tickets directory")
        ticket_files = sorted(CLEAN_ROOM_DIR.glob("*.md"))
        self.assertGreater(len(ticket_files), 0, "Expected at least one clean-room ticket")
        for ticket in ticket_files:
            body = ticket.read_text(encoding="utf-8")
            for pattern in _FORBIDDEN_CLEAN_ROOM_PATTERNS:
                match = re.search(pattern, body, flags=re.IGNORECASE)
                self.assertIsNone(
                    match,
                    f"Clean-room ticket {ticket.name} leaked forbidden context matching /{pattern}/",
                )


if __name__ == "__main__":
    unittest.main()
