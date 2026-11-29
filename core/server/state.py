"""Shared ServerState wiring SQLite storage, LLM router, VPS broker client, audio providers, and WS hub."""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable

from core.kernel.bus import ServiceKernel
from core.kernel.creator import CreatorManager
from core.kernel.loader import PluginLoader
from core.llm.router import FailoverRouter
from core.llm.store import EndpointStore
from core.storage import (
    AuditRepository,
    SessionRepository,
    UsageRepository,
    UserRepository,
    WorkspaceRepository,
    initialize_database,
)
from core.vps_client import SystemControlClient

from .auth import AuthService
from .config import ServerConfig


class ServerState:
    """Owns all live backend services for a single Deified Hermes server instance."""

    def __init__(
        self,
        config: ServerConfig,
        *,
        vps_client: SystemControlClient | None = None,
        asr_provider: Any = None,
        tts_provider: Any = None,
        agent_runner: Callable[..., Any] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self.config.data_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.db_lock = threading.RLock()
        self.db_path = self.config.data_root / "deify.db"
        self.conn = initialize_database(self.db_path, check_same_thread=False)

        self.users = UserRepository(self.conn)
        self.workspaces = WorkspaceRepository(self.conn, self.config.data_root)
        self.sessions = SessionRepository(self.conn)
        self.usage = UsageRepository(self.conn)
        self.audit = AuditRepository(self.conn)

        self.llm_store = EndpointStore(self.config.data_root / "llm_endpoints.db", key=self.config.master_key)
        self.llm_router = FailoverRouter(self.llm_store)

        self.vps_client = vps_client
        self.asr_provider = asr_provider
        self.tts_provider = tts_provider
        self.agent_runner = agent_runner
        self.auth_service = AuthService(config, clock=clock)
        self.ws_hub: Any = None  # Attached by ws.py during app initialization

        sandbox_mode = os.environ.get("DEIFY_PLUGIN_SANDBOX_MODE", "bwrap")
        if sandbox_mode not in ("bwrap", "container_subprocess"):
            sandbox_mode = "bwrap"
        self.plugin_kernel = ServiceKernel()
        self.plugin_loader = PluginLoader(
            self.plugin_kernel,
            sandbox_mode=sandbox_mode,
        )
        self.creator = CreatorManager(self.config.data_root, loader=self.plugin_loader)

    def close(self) -> None:
        for pid in list(self.plugin_loader._hosts):
            try:
                self.plugin_loader.unmount(pid)
            except Exception:
                pass
        with self.db_lock:
            self.conn.close()
        self.llm_store.close()
