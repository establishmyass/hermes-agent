#!/usr/bin/env python3
"""Hermes CLI - Minimal main entry point (Deified Hermes).

Stripped subcommand router supporting: serve, user, plugin, backup, doctor.
No TUI/REPL/interactive CLI.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sqlite3
import sys
from pathlib import Path
from urllib.parse import quote

# hermes_bootstrap must be the very first import
try:
    import hermes_bootstrap
except ModuleNotFoundError as exc:
    if exc.name != "hermes_bootstrap" and not "hermes_bootstrap".startswith(f"{exc.name}."):
        raise

# Early recovery from interrupted pulls
try:
    from hermes_cli import _early_recovery as _early_recovery_mod
    if _early_recovery_mod.restore_interrupted_pull():
        _early_recovery_mod.relaunch_after_restore()
except Exception:
    pass

# Windows: suppress platform version console
try:
    from hermes_cli._subprocess_compat import suppress_platform_ver_console
    suppress_platform_ver_console()
except Exception:
    pass

# Project root setup
try:
    _bootstrap_root = os.path.realpath(os.path.join(os.path.dirname(__file__), os.pardir))
    if _bootstrap_root not in sys.path:
        sys.path.insert(0, _bootstrap_root)
    from hermes_cli import _startup_fast
    _startup_fast.normalize_hermes_home_env()
except Exception:
    pass


def _build_minimal_parser() -> argparse.ArgumentParser:
    """Build minimal argparse tree for Deified Hermes CLI."""
    parser = argparse.ArgumentParser(
        prog="hermes",
        description="Deified Hermes Agent CLI",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s 0.1.0",
        help="Show version",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        help="Commands",
    )

    # serve
    serve_p = subparsers.add_parser("serve", help="Start hardened Deified Hermes API & PWA server")
    serve_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    serve_p.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    serve_p.add_argument("--dev-http", action="store_true", help="Allow non-HTTPS cookies for local development")
    serve_p.set_defaults(func=cmd_serve)

    # user
    user_p = subparsers.add_parser("user", help="User management (create/list accounts and TOTP enrollment)")
    user_sub = user_p.add_subparsers(dest="user_command")
    user_create = user_sub.add_parser("create", help="Create a user with encrypted RFC 6238 TOTP enrollment")
    user_create.add_argument("--username", required=True, help="Unique username (e.g. owner)")
    user_create.add_argument("--display-name", default="", help="Human-readable display name")
    user_create.add_argument("--role", choices=("owner", "member", "viewer"), default="member", help="Global RBAC role")
    user_create.add_argument("--dev-http", action="store_true", help="Use dev-http config defaults")
    user_create.set_defaults(func=cmd_user_create)

    user_list = user_sub.add_parser("list", help="List configured users")
    user_list.add_argument("--dev-http", action="store_true", help="Use dev-http config defaults")
    user_list.set_defaults(func=cmd_user_list)
    user_p.set_defaults(func=lambda _args: user_p.print_help())

    # plugin
    plugin_p = subparsers.add_parser("plugin", help="Plugin management")
    plugin_p.set_defaults(func=cmd_stub)

    # backup
    backup_p = subparsers.add_parser("backup", help="Backup Hermes home")
    backup_p.set_defaults(func=cmd_stub)

    # doctor
    doctor_p = subparsers.add_parser("doctor", help="Check runtime security and configuration health")
    doctor_p.add_argument("--dev-http", action="store_true", help="Allow non-HTTPS origins during check")
    doctor_p.set_defaults(func=cmd_doctor)

    return parser


def configure_runtime_services():
    """Bind container-side runtime transports (host broker client) during startup."""
    from core.vps_client import install_from_env

    return install_from_env()


def cmd_serve(args):
    """Startup entry point for the hardened FastAPI server."""
    import uvicorn
    from core.server import ServerConfig, create_app

    vps_client = configure_runtime_services()
    config = ServerConfig.from_env(dev_http=bool(getattr(args, "dev_http", False)))
    app = create_app(config, vps_client=vps_client)
    uvicorn.run(app, host=args.host, port=args.port)


def cmd_user_create(args):
    """Create a user in SQLite with a newly generated encrypted TOTP secret."""
    from core.server.auth import encrypt_totp_secret
    from core.server.config import ServerConfig
    from core.storage import UserRepository, initialize_database

    config = ServerConfig.from_env(dev_http=bool(getattr(args, "dev_http", False)))
    config.data_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    conn = initialize_database(config.data_root / "deify.db")
    try:
        repo = UserRepository(conn)
        raw_secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
        enc_secret = encrypt_totp_secret(config.master_key, raw_secret)
        display_name = args.display_name.strip() or args.username.strip()
        user = repo.create_user(
            username=args.username.strip(),
            display_name=display_name,
            role=args.role,
            totp_secret_enc=enc_secret,
        )
    finally:
        conn.close()

    issuer = quote("Deified Hermes")
    account = quote(user.username)
    uri = f"otpauth://totp/{issuer}:{account}?secret={raw_secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
    print(f"Created user: {user.username} (id={user.id}, role={user.role})")
    print(f"TOTP Secret (save once in authenticator app): {raw_secret}")
    print(f"otpauth URI: {uri}")


def cmd_user_list(args):
    """List users stored in SQLite."""
    from core.server.config import ServerConfig
    from core.storage import UserRepository, initialize_database

    config = ServerConfig.from_env(dev_http=bool(getattr(args, "dev_http", False)))
    db_path = config.data_root / "deify.db"
    if not db_path.exists():
        print("No users database initialized yet.")
        return
    conn = initialize_database(db_path)
    try:
        repo = UserRepository(conn)
        rows = [
            {
                "id": u.id,
                "username": u.username,
                "role": u.role,
                "disabled": u.disabled_at is not None,
            }
            for u in repo.list_users()
        ]
    finally:
        conn.close()
    print(json.dumps(rows, indent=2))


def cmd_doctor(args):
    """Verify runtime prerequisites (SQLite >= 3.51.3, data root, broker socket, SPA, config)."""
    from core.server.config import ServerConfig

    checks: list[tuple[str, bool, str]] = []
    v = sqlite3.sqlite_version_info
    checks.append(("sqlite_version>=3.51.3", v >= (3, 51, 3), sqlite3.sqlite_version))

    try:
        cfg = ServerConfig.from_env(dev_http=bool(getattr(args, "dev_http", False)))
        checks.append(("server_config", True, f"data_root={cfg.data_root} origins={list(cfg.allowed_origins)}"))
        static_ok = bool(cfg.static_dir and (cfg.static_dir / "index.html").is_file())
        checks.append(("static_spa", static_ok, str(cfg.static_dir or "unset")))
    except Exception as exc:
        checks.append(("server_config", False, str(exc)))

    broker_sock = Path(os.environ.get("AGENT_BROKER_SOCKET", "/run/agent-broker/broker.sock"))
    checks.append(("broker_socket", broker_sock.exists(), str(broker_sock)))

    sandbox_mode = os.environ.get("DEIFY_PLUGIN_SANDBOX_MODE", "bwrap")
    checks.append(("plugin_sandbox_mode", sandbox_mode in ("bwrap", "container_subprocess"), sandbox_mode))

    failed = False
    for name, ok, detail in checks:
        tag = "OK" if ok else "WARN"
        if name in ("sqlite_version>=3.51.3", "server_config", "plugin_sandbox_mode") and not ok:
            tag = "FAIL"
            failed = True
        print(f"[{tag}] {name}: {detail}")

    if failed:
        sys.exit(1)


def cmd_stub(args):
    """Stub handler for unimplemented minimal CLI commands."""
    cmd = getattr(args, "command", None) or "help"
    print(f"{cmd}: manage via Web PWA (/api/plugins or workspace export)", file=sys.stderr)
    sys.exit(1)


def main():
    """Main entry point."""
    parser = _build_minimal_parser()
    args = parser.parse_args()

    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()
        sys.exit(0)


if __name__ == "__main__":
    main()
