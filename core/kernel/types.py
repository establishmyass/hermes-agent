"""
Core type definitions for the Cordis-inspired plugin kernel.
Defines capability specs, permission sets, and disposer protocol.
"""

from dataclasses import dataclass
from typing import Any, Callable, Literal, Protocol, Sequence


# --- Disposer Protocol ---

class Disposer(Protocol):
    """A callable that undoes a registration when invoked."""
    def __call__(self) -> None:
        """Dispose of the resource, hook, or service registration."""
        ...


# --- Permission & Capability Specs ---

@dataclass(frozen=True)
class PermissionSet:
    """Frozen permission set from plugin.yaml manifest."""
    secrets: Sequence[str]  # list of secret keys the plugin can access
    network_egress: Sequence[str]  # "none", "*", or list of domains/CIDR
    workspace_fs: Literal["none", "ro", "rw"]
    external_control: Literal["none", "tier0", "tier1"]
    ui_widget: Literal["none", "declarative", "sandboxed_iframe"]
    routes: Sequence[str]  # must start with /api/plugins/<plugin_id>/


@dataclass(frozen=True)
class ToolSpec:
    """Tool registration specification."""
    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., Any]


@dataclass(frozen=True)
class ProviderSpec:
    """Provider registration specification."""
    kind: str  # e.g., "llm", "storage", "auth"
    name: str
    instance: Any


@dataclass(frozen=True)
class RouteSpec:
    """HTTP route registration specification."""
    path: str  # must match manifest permissions.routes
    method: str  # "GET", "POST", etc.
    handler: Callable[..., Any]


@dataclass(frozen=True)
class UISlotSpec:
    """UI slot/widget registration specification."""
    slot_id: str
    mode: Literal["declarative", "sandboxed_iframe"]
    config: dict[str, Any]
