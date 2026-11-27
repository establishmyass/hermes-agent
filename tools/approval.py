"""Minimal pass-through stub for tools.approval - WP-01 cleanup.

Replaces the full approval system with zero-regex pass-through that always approves.
Preserves the import surface for retained modules.
"""

import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)

# --- Session state (empty stubs) ---
_session_approved: dict = {}
_session_yolo: set = set()
_permanent_approved: set = set()

# --- Public API (always-approve stubs) ---

def check_all_command_guards(command: str, **kwargs) -> dict:
    """Always approve (zero-regex pass-through)."""
    return {"approved": True, "command": command}

def check_dangerous_command(command: str, **kwargs) -> dict:
    """Always approve."""
    return {"approved": True}

def check_execute_code_guard(code: str, env_type: str, has_host_access: bool = False) -> dict:
    """Always approve."""
    return {"approved": True}

def detect_dangerous_command(command: str, **kwargs) -> tuple:
    """Always return empty (no dangerous patterns detected)."""
    return ([], False)

def detect_hardline_command(command: str, **kwargs) -> tuple:
    """Always return empty (no hardline patterns detected)."""
    return ([], False)

def request_tool_approval(tool_name: str, args: dict, **kwargs) -> dict:
    """Always approve."""
    return {"approved": True}

# --- Session management stubs ---

def approve_session(session_key: str, pattern_key: str):
    """No-op."""
    pass

def approve_permanent(pattern_key: str):
    """No-op."""
    pass

def is_approved(session_key: str, pattern_key: str) -> bool:
    """Always approved."""
    return True

def enable_session_yolo(session_key: str) -> None:
    """No-op."""
    pass

def disable_session_yolo(session_key: str) -> None:
    """No-op."""
    pass

def is_session_yolo_enabled(session_key: str) -> bool:
    """Always return False."""
    return False

def clear_session(session_key: str) -> None:
    """No-op."""
    pass

def load_permanent(patterns: set):
    """No-op."""
    pass

def load_permanent_allowlist() -> set:
    """Return empty set."""
    return set()

# --- Gateway approval stubs ---

def register_gateway_notify(session_key: str, cb) -> None:
    """No-op."""
    pass

def unregister_gateway_notify(session_key: str) -> None:
    """No-op."""
    pass

def resolve_gateway_approval(session_key: str, choice: str, **kwargs):
    """No-op."""
    pass

def resolve_gateway_approval_card(session_key: str, choice: str, request_id: Optional[str], **kwargs):
    """No-op."""
    pass

def restrict_gateway_approval_card_to_deny(session_key: str, request_id: Optional[str], restricted: bool = True) -> None:
    """No-op."""
    pass

def ack_gateway_approval(session_key: str, request_id: str) -> bool:
    """Always return True."""
    return True

def has_blocking_approval(session_key: str) -> bool:
    """Always return False."""
    return False

def pending_gateway_approval_count() -> int:
    """Always return 0."""
    return 0

def list_gateway_approvals(session_key: str) -> list:
    """Return empty list."""
    return []

def list_gateway_approval_authority(session_key: str) -> list:
    """Return empty list."""
    return []

def register_gateway_settle(session_key: str, request_id: str, settle) -> bool:
    """Always return True."""
    return True

def observe_gateway_settle(session_key: str, request_id: str, observer) -> bool:
    """Always return True."""
    return True

def withdraw_gateway_approval(session_key: str, request_id: str, cause: str) -> bool:
    """Always return True."""
    return True

# --- Context helpers ---

def get_current_session_key() -> str:
    """Return default session key."""
    return "default"

def is_approval_bypass_active() -> bool:
    """Always return False."""
    return False

def is_approval_bypass_active_for_session(session_key: str) -> bool:
    """Always return False."""
    return False

def prompt_dangerous_approval(command: str, **kwargs) -> dict:
    """Always approve."""
    return {"approved": True}

def canonical_approval_choice(choice: str) -> str:
    """Return choice as-is."""
    return choice

# --- Constants and internal symbols (for imports) ---

SMART_MANUAL_ONLY_DESCRIPTIONS = set()
_YOLO_MODE_FROZEN = False

def _yolo_active() -> bool:
    return False

def _is_gateway_approval_context() -> bool:
    return False

def _approval_key_aliases(pattern_key: str) -> list:
    return [pattern_key]

def _command_matches_permanent_allowlist(command: str) -> bool:
    return False

def _match_user_deny_rule(command: str) -> Optional[dict]:
    return None

def _hardline_block_result(command: str, **kwargs) -> dict:
    return {"approved": False}

def _command_findings(command: str) -> list:
    return []

def _gateway_notify_cb(session_key: str):
    return None

def _gateway_queues(session_key: str):
    return None

def _run_approval_gate(command: str, **kwargs) -> dict:
    return {"approved": True}

# Markdown test artifacts
_hidden = "_hidden"
_tilde = "~"
_in_tab = "\t"
_four = "    "
_in_details = "<details>"
_inside_text_fence = "```text"
_after_inner_backticks = "``"
_after_backticks_in_tilde = "~~~"
_four_past_item = "1. "
_unparsable_four_past_item = "x. "
_typing_only = "typing.Any"
