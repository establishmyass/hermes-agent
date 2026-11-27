# WP-09 — Reversible `apply(ctx)` Service Bus & Plugin Manifest Library (`core/kernel/`)

> **Work Type:** Pure Python Microkernel Library (Self-Contained Specification)  
> **Scope:** Implement a clean, reversible, dependency-injected plugin service bus (`core/kernel/`) inspired by Cordis (`apply(ctx)` with atomic disposers, `ctx.inject([...], cb)` service wiring, and typed `plugin.yaml` capability manifests) ready to unify tool, hook, provider, route, and UI-slot registration.

---

## 1. Branch & Scope
- **Base branch:** `deify/main` (can run in parallel with M1/M2 tickets!)
- **Working branch:** `deify/wp-09-cordis-plugin-bus`
- **Allowed to create / modify:**
  - `core/kernel/__init__.py`
  - `core/kernel/manifest.py` (frozen dataclasses & strict YAML validator for `plugin.yaml`)
  - `core/kernel/types.py` (`ToolSpec`, `ProviderSpec`, `RouteSpec`, `UISlotSpec`, `PermissionSet`, `Disposer`)
  - `core/kernel/bus.py` (`ServiceKernel`, `PluginScope`, `PluginContext`, service DI registry, hook emitter, atomic teardown/reload)
  - `tests/deification/test_wp09_cordis_bus.py`
- **Out-of-Scope Paths (DO NOT MODIFY):**
  - `docs/`, `broker/`, `frontend/`, `deploy/`, `hermes_cli/plugin_host*.py` (process-isolation wiring happens in a subsequent ticket)

---

## 2. Concrete Technical Requirements

### 2.1 Manifest Schema (`core/kernel/manifest.py`)
Parse and strictly validate `plugin.yaml` into a frozen `PluginManifest` dataclass:
```yaml
id: "example.weather"           # regex: ^[a-z0-9][a-z0-9._-]{1,63}$
version: "1.0.0"                # semver-like non-empty string
name: "Weather Plugin"
tier: "isolated"                # Literal["kernel", "isolated"]
entry: "plugin:apply"           # module:callable
inject: ["storage"]             # optional list of service names
provides: ["service.weather"]   # optional list of service names
permissions:
  secrets: []                   # list[str]
  network_egress: ["none"]      # list[str] ("none", "*", or domain/CIDR strings)
  workspace_fs: "none"          # Literal["none", "ro", "rw"]
  external_control: "none"      # Literal["none", "tier0", "tier1"]
  ui_widget: "none"             # Literal["none", "declarative", "sandboxed_iframe"]
  routes: []                    # list[str] (must start with "/api/plugins/<plugin_id>/")
```
Validation rules:
- Reject unknown `tier`, unknown `workspace_fs`, unknown `external_control`, or unknown `ui_widget`.
- Reject `routes` not prefixed with `/api/plugins/<plugin_id>/` (prevents route hijacking).
- Reject `id` with path separators or uppercase characters.
- Ignore unknown top-level metadata fields gracefully for forward compatibility (only validate known contract fields strictly).

### 2.2 Reversible `PluginContext` & Service DI (`core/kernel/bus.py`)
Implement `ServiceKernel` and per-plugin `PluginContext`:
- `kernel.mount(manifest, apply_fn, *, allow_kernel_tier: bool = False) -> PluginScope`:
  - **Hard Policy Check:** If `manifest.tier == "kernel"` and `allow_kernel_tier` is `False`, raise `PermissionError` immediately.
  - Supports both sync `apply(ctx)` and async `async def apply(ctx)`.
  - If `apply(ctx)` raises mid-way, automatically runs every already-registered disposer in **LIFO order** (rollback with zero partial registrations left behind!).
- Every registration method on `PluginContext` returns a `Disposer` callable AND registers it on the plugin's scope:
  - `ctx.provide(service_name: str, instance: Any) -> Disposer`
  - `ctx.inject(service_names: Sequence[str], callback: Callable[[PluginContext], None]) -> Disposer` — fires immediately when all named services are available; if any required service is later disposed, automatically disposes the child sub-scope created by `callback` and re-mounts if the service returns!
  - `ctx.register_tool(spec: ToolSpec) -> Disposer` (rejects duplicate active tool names cleanly)
  - `ctx.on(event_name: str, handler: Callable[..., Any]) -> Disposer` (with keyword signature inspection so narrow handlers only receive kwargs they accept)
  - `ctx.register_provider(kind: str, name: str, provider: Any) -> Disposer`
  - `ctx.register_route(spec: RouteSpec) -> Disposer` (enforces `spec.path` matches manifest `permissions.routes`)
  - `ctx.register_ui_slot(spec: UISlotSpec) -> Disposer` (enforces `spec.mode` is permitted by manifest `permissions.ui_widget`)
  - `ctx.on_dispose(fn: Callable[[], Any]) -> Disposer`
- `kernel.unmount(plugin_id: str)` / `kernel.reload(plugin_id, new_manifest, new_apply_fn)`:
  - Disposes all child scopes & disposers in LIFO order, guaranteeing zero dangling tools, hooks, providers, routes, services, or UI slots.
  - Collects & logs disposer exceptions without aborting cleanup of remaining disposers.

---

## 3. Required Tests & Verification
Create `tests/deification/test_wp09_cordis_bus.py`:
1. Manifest validation tests: valid YAML parses cleanly; invalid `id`, unauthorized route prefix, or unknown permission enum raises `ValueError`.
2. Kernel tier enforcement: `mount(..., allow_kernel_tier=False)` rejects `tier: kernel` with `PermissionError`.
3. Reversible lifecycle & rollback test: plugin registers 3 tools + 2 hooks + 1 UI slot, then unmounts → zero entries remain in kernel registries; failing mid-`apply()` rolls back all prior registrations cleanly.
4. Service DI (`provide` / `inject`) test: Plugin B injects `"storage"` before Plugin A provides it → B's callback activates as soon as A mounts; when A unmounts, B's injected child scope automatically disposes; when A remounts, B re-activates cleanly!
5. Permission enforcement test: plugin with `ui_widget: none` fails `ctx.register_ui_slot(...)`; plugin with undeclared route prefix fails `ctx.register_route(...)`.
6. Hot-reload test: `kernel.reload()` atomically swaps v1 tool handler for v2 with zero leaked hooks.
7. `scripts/deify_check.sh` passes completely.
