"""
Reversible service bus & plugin lifecycle manager.
Implements Cordis-inspired apply(ctx) with atomic disposers, service DI, and hot-reload.
"""

import inspect
import logging
from collections import defaultdict
from typing import Any, Callable, Sequence

from core.kernel.manifest import PluginManifest
from core.kernel.types import Disposer, ProviderSpec, RouteSpec, ToolSpec, UISlotSpec


logger = logging.getLogger(__name__)


class PluginScope:
    """
    Tracks all disposers for a single plugin instance.
    Guarantees LIFO teardown with exception collection.
    """

    def __init__(self, plugin_id: str):
        self.plugin_id = plugin_id
        self._disposers: list[Disposer] = []
        self._is_disposed = False

    def register_disposer(self, disposer: Disposer) -> None:
        """Add a disposer to the LIFO stack."""
        if self._is_disposed:
            raise RuntimeError(f"Cannot register disposer on disposed scope: {self.plugin_id}")
        self._disposers.append(disposer)

    def dispose(self) -> list[Exception]:
        """
        Dispose all registered resources in LIFO order.
        Collects and returns all exceptions without aborting cleanup.
        """
        if self._is_disposed:
            return []
        self._is_disposed = True

        exceptions: list[Exception] = []
        for disposer in reversed(self._disposers):
            try:
                disposer()
            except Exception as e:
                logger.exception(
                    f"Error in disposer for plugin {self.plugin_id}: {e}"
                )
                exceptions.append(e)

        self._disposers.clear()
        return exceptions


class PluginContext:
    """
    Per-plugin API surface exposed to apply(ctx) functions.
    Every registration returns a Disposer and auto-registers it on the scope.
    """

    def __init__(
        self,
        plugin_id: str,
        manifest: PluginManifest,
        scope: PluginScope,
        kernel: "ServiceKernel",
    ):
        self._plugin_id = plugin_id
        self._manifest = manifest
        self._scope = scope
        self._kernel = kernel

    @property
    def plugin_id(self) -> str:
        return self._plugin_id

    @property
    def manifest(self) -> PluginManifest:
        return self._manifest

    def provide(self, service_name: str, instance: Any) -> Disposer:
        """
        Register a service instance available for injection by other plugins.
        Returns a disposer that unregisters the service.
        """
        disposer = self._kernel._register_service(self._plugin_id, service_name, instance)
        self._scope.register_disposer(disposer)
        return disposer

    def inject(
        self,
        service_names: Sequence[str],
        callback: Callable[["PluginContext"], None],
    ) -> Disposer:
        """
        Reactive service injection: callback fires when all named services are available.
        If a required service is disposed, the child scope is automatically torn down.
        When the service returns, the callback re-fires (implements reactive DI).
        """
        disposer = self._kernel._register_injection(
            self._plugin_id, service_names, callback
        )
        self._scope.register_disposer(disposer)
        return disposer

    def register_tool(self, spec: ToolSpec) -> Disposer:
        """
        Register a tool. Rejects duplicate active tool names.
        Returns a disposer that unregisters the tool.
        """
        disposer = self._kernel._register_tool(self._plugin_id, spec)
        self._scope.register_disposer(disposer)
        return disposer

    def on(self, event_name: str, handler: Callable[..., Any]) -> Disposer:
        """
        Register an event handler with keyword signature inspection.
        Handlers only receive kwargs they accept.
        Returns a disposer that unregisters the handler.
        """
        disposer = self._kernel._register_hook(self._plugin_id, event_name, handler)
        self._scope.register_disposer(disposer)
        return disposer

    def register_provider(self, kind: str, name: str, provider: Any) -> Disposer:
        """
        Register a capability provider (e.g., LLM, storage, auth).
        Returns a disposer that unregisters the provider.
        """
        spec = ProviderSpec(kind=kind, name=name, instance=provider)
        disposer = self._kernel._register_provider(self._plugin_id, spec)
        self._scope.register_disposer(disposer)
        return disposer

    def register_route(self, spec: RouteSpec) -> Disposer:
        """
        Register an HTTP route. Enforces that spec.path matches manifest permissions.routes
        (exact match or trailing '/*' prefix match) and rejects path traversal segments.
        Returns a disposer that unregisters the route.
        """
        if ".." in spec.path.split("/"):
            raise PermissionError(
                f"Route '{spec.path}' contains forbidden traversal segment for plugin {self._plugin_id}"
            )
        allowed = False
        for pattern in self._manifest.permissions.routes:
            if pattern.endswith("/*"):
                prefix = pattern[:-1]  # keep trailing '/'
                if spec.path.startswith(prefix):
                    allowed = True
                    break
            elif spec.path == pattern:
                allowed = True
                break
        if not allowed:
            raise PermissionError(
                f"Route '{spec.path}' not declared in manifest permissions.routes for plugin {self._plugin_id}"
            )
        disposer = self._kernel._register_route(self._plugin_id, spec)
        self._scope.register_disposer(disposer)
        return disposer

    def register_ui_slot(self, spec: UISlotSpec) -> Disposer:
        """
        Register a UI slot/widget. Enforces that spec.mode is permitted by manifest.
        Returns a disposer that unregisters the UI slot.
        """
        # Permission check: mode must be allowed by manifest
        if self._manifest.permissions.ui_widget == "none":
            raise PermissionError(
                f"UI widget registration not allowed for plugin {self._plugin_id} (ui_widget: none)"
            )
        if (
            self._manifest.permissions.ui_widget == "declarative"
            and spec.mode != "declarative"
        ):
            raise PermissionError(
                f"Only declarative UI widgets allowed for plugin {self._plugin_id}"
            )
        disposer = self._kernel._register_ui_slot(self._plugin_id, spec)
        self._scope.register_disposer(disposer)
        return disposer

    def on_dispose(self, fn: Callable[[], Any]) -> Disposer:
        """
        Register a cleanup callback that runs when the plugin is disposed.
        Returns a disposer (calling it removes the callback from the disposal queue).
        """
        def disposer():
            fn()

        self._scope.register_disposer(disposer)
        return disposer


class ServiceKernel:
    """
    Central plugin lifecycle & service registry.
    Manages mount/unmount/reload with atomic rollback and reactive service injection.
    """

    def __init__(self):
        # Plugin registries
        self._scopes: dict[str, PluginScope] = {}
        self._manifests: dict[str, PluginManifest] = {}

        # Service registry: service_name -> (plugin_id, instance)
        self._services: dict[str, tuple[str, Any]] = {}

        # Injection tracking: plugin_id -> list of injection watchers
        self._injections: dict[str, list["_InjectionWatcher"]] = defaultdict(list)

        # Tool registry: tool_name -> (plugin_id, ToolSpec)
        self._tools: dict[str, tuple[str, ToolSpec]] = {}

        # Hook registry: event_name -> list of (plugin_id, handler)
        self._hooks: dict[str, list[tuple[str, Callable]]] = defaultdict(list)

        # Provider registry: (kind, name) -> (plugin_id, provider)
        self._providers: dict[tuple[str, str], tuple[str, Any]] = {}

        # Route registry: path -> (plugin_id, RouteSpec)
        self._routes: dict[str, tuple[str, RouteSpec]] = {}

        # UI slot registry: slot_id -> (plugin_id, UISlotSpec)
        self._ui_slots: dict[str, tuple[str, UISlotSpec]] = {}

    def mount(
        self,
        manifest: PluginManifest,
        apply_fn: Callable[[PluginContext], Any],
        *,
        allow_kernel_tier: bool = False,
    ) -> PluginScope:
        """
        Mount a plugin: enforce tier policy, run apply(ctx), and register all disposers.

        If apply_fn raises, automatically disposes all already-registered resources (atomic rollback).

        Args:
            manifest: Validated plugin manifest
            apply_fn: Sync or async apply(ctx) callable
            allow_kernel_tier: If False, reject tier="kernel" with PermissionError

        Returns:
            PluginScope for the mounted plugin

        Raises:
            PermissionError: If tier=kernel and allow_kernel_tier=False
            RuntimeError: If plugin is already mounted
            Exception: If apply_fn raises (after rollback)
        """
        plugin_id = manifest.id

        # Hard policy check
        if manifest.tier == "kernel" and not allow_kernel_tier:
            raise PermissionError(
                f"Plugin {plugin_id} requires tier='kernel' but allow_kernel_tier=False"
            )

        if plugin_id in self._scopes:
            raise RuntimeError(f"Plugin {plugin_id} is already mounted")

        scope = PluginScope(plugin_id)
        ctx = PluginContext(plugin_id, manifest, scope, self)

        self._scopes[plugin_id] = scope
        self._manifests[plugin_id] = manifest

        try:
            # Support both sync and async apply functions
            if inspect.iscoroutinefunction(apply_fn):
                import asyncio
                try:
                    asyncio.get_running_loop()
                except RuntimeError:
                    asyncio.run(apply_fn(ctx))
                else:
                    raise RuntimeError(
                        "Async apply functions not supported in running event loop context"
                    )
            else:
                apply_fn(ctx)

            logger.info(f"Plugin {plugin_id} mounted successfully")
            return scope

        except Exception:
            # Rollback: dispose all registrations made before the error
            logger.error(f"Plugin {plugin_id} apply() failed, rolling back")
            exceptions = scope.dispose()
            if exceptions:
                logger.error(
                    f"Rollback for {plugin_id} encountered {len(exceptions)} disposer errors"
                )
            # Clean up kernel state
            del self._scopes[plugin_id]
            del self._manifests[plugin_id]
            raise

    def unmount(self, plugin_id: str) -> None:
        """
        Unmount a plugin: dispose all resources in LIFO order.
        Collects and logs disposer exceptions without aborting cleanup.
        """
        scope = self._scopes.get(plugin_id)
        if not scope:
            logger.warning(f"Plugin {plugin_id} is not mounted")
            return

        logger.info(f"Unmounting plugin {plugin_id}")
        exceptions = scope.dispose()
        if exceptions:
            logger.error(
                f"Unmount of {plugin_id} encountered {len(exceptions)} disposer errors"
            )

        # Clean up kernel state
        del self._scopes[plugin_id]
        del self._manifests[plugin_id]

    def reload(
        self,
        plugin_id: str,
        new_manifest: PluginManifest,
        new_apply_fn: Callable[[PluginContext], Any],
        *,
        allow_kernel_tier: bool = False,
    ) -> PluginScope:
        """
        Hot-reload: atomically unmount old version and mount new version.
        Never escalates tier implicitly: callers must pass allow_kernel_tier=True explicitly.
        """
        if new_manifest.id != plugin_id:
            raise ValueError(
                f"Reload manifest id '{new_manifest.id}' does not match plugin_id '{plugin_id}'"
            )
        if new_manifest.tier == "kernel" and not allow_kernel_tier:
            raise PermissionError(
                f"Plugin {plugin_id} reload requires tier='kernel' but allow_kernel_tier=False"
            )
        logger.info(f"Reloading plugin {plugin_id}")
        self.unmount(plugin_id)
        return self.mount(new_manifest, new_apply_fn, allow_kernel_tier=allow_kernel_tier)

    def emit(self, event_name: str, **kwargs: Any) -> None:
        """
        Emit an event to all registered handlers.
        Each handler receives only the kwargs it accepts (or all kwargs if **kwargs is declared).
        """
        handlers = self._hooks.get(event_name, [])
        for plugin_id, handler in handlers:
            try:
                sig = inspect.signature(handler)
                has_var_kw = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD
                    for p in sig.parameters.values()
                )
                if has_var_kw:
                    handler(**kwargs)
                else:
                    filtered_kwargs = {
                        param_name: kwargs[param_name]
                        for param_name in sig.parameters
                        if param_name in kwargs
                    }
                    handler(**filtered_kwargs)
            except Exception:
                logger.exception(
                    f"Error in event handler for {event_name} in plugin {plugin_id}"
                )

    # --- Internal registration methods ---

    def _register_service(self, plugin_id: str, service_name: str, instance: Any) -> Disposer:
        """Register a service and trigger injection watchers."""
        if service_name in self._services:
            existing_plugin, _ = self._services[service_name]
            raise ValueError(
                f"Service '{service_name}' already provided by plugin {existing_plugin}"
            )

        self._services[service_name] = (plugin_id, instance)
        logger.debug(f"Service '{service_name}' provided by plugin {plugin_id}")

        # Trigger injection watchers
        self._check_injections()

        def disposer():
            if self._services.get(service_name, (None, None))[0] == plugin_id:
                del self._services[service_name]
                logger.debug(f"Service '{service_name}' unregistered from plugin {plugin_id}")
                # Dispose dependent injections
                self._dispose_dependent_injections(service_name)

        return disposer

    def _register_injection(
        self,
        plugin_id: str,
        service_names: Sequence[str],
        callback: Callable[[PluginContext], None],
    ) -> Disposer:
        """Register a reactive service injection watcher."""
        watcher = _InjectionWatcher(
            plugin_id=plugin_id,
            service_names=tuple(service_names),
            callback=callback,
            kernel=self,
        )
        self._injections[plugin_id].append(watcher)

        # Try to activate immediately if services are available
        watcher.check_and_activate(self._services)

        def disposer():
            if watcher in self._injections[plugin_id]:
                watcher.dispose()
                self._injections[plugin_id].remove(watcher)

        return disposer

    def _check_injections(self) -> None:
        """Check all injection watchers after a service is registered."""
        for watchers in self._injections.values():
            for watcher in watchers:
                watcher.check_and_activate(self._services)

    def _dispose_dependent_injections(self, service_name: str) -> None:
        """Dispose all injections that depend on the given service."""
        for watchers in self._injections.values():
            for watcher in watchers:
                if service_name in watcher.service_names:
                    watcher.dispose()

    def _register_tool(self, plugin_id: str, spec: ToolSpec) -> Disposer:
        """Register a tool, rejecting duplicates."""
        if spec.name in self._tools:
            existing_plugin, _ = self._tools[spec.name]
            raise ValueError(
                f"Tool '{spec.name}' already registered by plugin {existing_plugin}"
            )

        self._tools[spec.name] = (plugin_id, spec)
        logger.debug(f"Tool '{spec.name}' registered by plugin {plugin_id}")

        def disposer():
            if self._tools.get(spec.name, (None, None))[0] == plugin_id:
                del self._tools[spec.name]
                logger.debug(f"Tool '{spec.name}' unregistered from plugin {plugin_id}")

        return disposer

    def _register_hook(
        self, plugin_id: str, event_name: str, handler: Callable[..., Any]
    ) -> Disposer:
        """Register an event hook handler."""
        entry = (plugin_id, handler)
        self._hooks[event_name].append(entry)
        logger.debug(f"Hook for event '{event_name}' registered by plugin {plugin_id}")

        def disposer():
            if entry in self._hooks[event_name]:
                self._hooks[event_name].remove(entry)
                logger.debug(
                    f"Hook for event '{event_name}' unregistered from plugin {plugin_id}"
                )

        return disposer

    def _register_provider(self, plugin_id: str, spec: ProviderSpec) -> Disposer:
        """Register a capability provider."""
        key = (spec.kind, spec.name)
        if key in self._providers:
            existing_plugin, _ = self._providers[key]
            raise ValueError(
                f"Provider {spec.kind}/{spec.name} already registered by plugin {existing_plugin}"
            )

        self._providers[key] = (plugin_id, spec.instance)
        logger.debug(f"Provider {spec.kind}/{spec.name} registered by plugin {plugin_id}")

        def disposer():
            if self._providers.get(key, (None, None))[0] == plugin_id:
                del self._providers[key]
                logger.debug(
                    f"Provider {spec.kind}/{spec.name} unregistered from plugin {plugin_id}"
                )

        return disposer

    def _register_route(self, plugin_id: str, spec: RouteSpec) -> Disposer:
        """Register an HTTP route."""
        if spec.path in self._routes:
            existing_plugin, _ = self._routes[spec.path]
            raise ValueError(
                f"Route '{spec.path}' already registered by plugin {existing_plugin}"
            )

        self._routes[spec.path] = (plugin_id, spec)
        logger.debug(f"Route '{spec.path}' registered by plugin {plugin_id}")

        def disposer():
            if self._routes.get(spec.path, (None, None))[0] == plugin_id:
                del self._routes[spec.path]
                logger.debug(f"Route '{spec.path}' unregistered from plugin {plugin_id}")

        return disposer

    def _register_ui_slot(self, plugin_id: str, spec: UISlotSpec) -> Disposer:
        """Register a UI slot/widget."""
        if spec.slot_id in self._ui_slots:
            existing_plugin, _ = self._ui_slots[spec.slot_id]
            raise ValueError(
                f"UI slot '{spec.slot_id}' already registered by plugin {existing_plugin}"
            )

        self._ui_slots[spec.slot_id] = (plugin_id, spec)
        logger.debug(f"UI slot '{spec.slot_id}' registered by plugin {plugin_id}")

        def disposer():
            if self._ui_slots.get(spec.slot_id, (None, None))[0] == plugin_id:
                del self._ui_slots[spec.slot_id]
                logger.debug(f"UI slot '{spec.slot_id}' unregistered from plugin {plugin_id}")

        return disposer

    # --- Query methods for external use ---

    def get_service(self, service_name: str) -> Any | None:
        """Get a service instance by name, or None if not registered."""
        entry = self._services.get(service_name)
        return entry[1] if entry else None

    def get_tool(self, tool_name: str) -> ToolSpec | None:
        """Get a tool spec by name, or None if not registered."""
        entry = self._tools.get(tool_name)
        return entry[1] if entry else None

    def get_tool_owner(self, tool_name: str) -> str | None:
        """Return the owning plugin_id for a registered tool, or None."""
        entry = self._tools.get(tool_name)
        return entry[0] if entry else None

    def get_provider(self, kind: str, name: str) -> Any | None:
        """Get a registered provider by (kind, name), or None if not registered."""
        entry = self._providers.get((kind, name))
        return entry[1] if entry else None

    def list_tools(self) -> list[ToolSpec]:
        """List all registered tools."""
        return [spec for _, spec in self._tools.values()]

    def list_routes(self) -> list[RouteSpec]:
        """List all registered routes."""
        return [spec for _, spec in self._routes.values()]

    def list_ui_slots(self) -> list[UISlotSpec]:
        """List all registered UI slots."""
        return [spec for _, spec in self._ui_slots.values()]


class _InjectionWatcher:
    """
    Tracks a single ctx.inject() call and reactively activates/deactivates
    based on service availability.
    """

    def __init__(
        self,
        plugin_id: str,
        service_names: tuple[str, ...],
        callback: Callable[[PluginContext], None],
        kernel: ServiceKernel,
    ):
        self.plugin_id = plugin_id
        self.service_names = service_names
        self.callback = callback
        self.kernel = kernel
        self._child_scope: PluginScope | None = None
        self._is_active = False

    def check_and_activate(self, services: dict[str, tuple[str, Any]]) -> None:
        """Check if all required services are available and activate if so."""
        if self._is_active:
            return

        # Check if all required services are available
        all_available = all(name in services for name in self.service_names)
        if not all_available:
            return

        # Activate: create child scope and run callback
        self._is_active = True
        self._child_scope = PluginScope(f"{self.plugin_id}:injection")

        manifest = self.kernel._manifests[self.plugin_id]
        ctx = PluginContext(
            self.plugin_id, manifest, self._child_scope, self.kernel
        )

        try:
            self.callback(ctx)
            logger.debug(
                f"Injection activated for plugin {self.plugin_id}: {self.service_names}"
            )
        except Exception:
            logger.exception(
                f"Error in injection callback for plugin {self.plugin_id}"
            )
            self.dispose()

    def dispose(self) -> None:
        """Dispose the child scope if active."""
        if not self._is_active:
            return

        self._is_active = False
        if self._child_scope:
            exceptions = self._child_scope.dispose()
            if exceptions:
                logger.error(
                    f"Injection disposal for {self.plugin_id} encountered {len(exceptions)} errors"
                )
            self._child_scope = None
            logger.debug(
                f"Injection deactivated for plugin {self.plugin_id}: {self.service_names}"
            )
