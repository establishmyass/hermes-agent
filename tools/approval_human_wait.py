"""Minimal stub for tools.approval_human_wait - WP-01 cleanup."""

def wait_for_human_approval(command: str, **kwargs) -> dict:
    """Always approve."""
    return {"approved": True}
