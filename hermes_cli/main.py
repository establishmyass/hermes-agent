#!/usr/bin/env python3
"""Hermes CLI - Minimal main entry point (WP-01 refactored).

Stripped subcommand router supporting: serve, user, plugin, backup, doctor.
No TUI/REPL/interactive CLI.
"""

import argparse
import sys
import os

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
    """Build minimal argparse tree for WP-01 refactored CLI."""
    parser = argparse.ArgumentParser(
        prog="hermes",
        description="Hermes Agent CLI",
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
    user_p = subparsers.add_parser("user", help="User management")
    user_p.set_defaults(func=cmd_stub)

    # plugin
    plugin_p = subparsers.add_parser("plugin", help="Plugin management")
    plugin_p.set_defaults(func=cmd_stub)

    # backup
    backup_p = subparsers.add_parser("backup", help="Backup Hermes home")
    backup_p.set_defaults(func=cmd_stub)

    # doctor
    doctor_p = subparsers.add_parser("doctor", help="Check configuration")
    doctor_p.set_defaults(func=cmd_stub)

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


def cmd_stub(args):
    """Stub handler for WP-01 minimal CLI."""
    cmd = getattr(args, "command", None) or "help"
    print(f"{cmd}: stub in WP-01 minimal CLI refactor", file=sys.stderr)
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
