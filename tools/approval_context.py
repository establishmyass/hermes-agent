"""Minimal stub for tools.approval_context - WP-01 cleanup."""

def _get_approval_config() -> dict:
    return {}

def _get_session_platform(session_key: str = None) -> str:
    return "unknown"

def _is_cron_approval_context() -> bool:
    return False

def _is_gateway_approval_context() -> bool:
    return False

def _is_interactive_cli() -> bool:
    return False

def _is_single_query_approval_context() -> bool:
    return False

def _is_unattended_platform_approval_context() -> bool:
    return False

def _resolve_cli_approval_callback():
    return None

def _should_fall_through_to_cli_approval() -> bool:
    return False

def get_current_session_key() -> str:
    return "default"

def is_local_interactive_session() -> bool:
    return False

def is_viewer_turn_with_approver() -> bool:
    return False
