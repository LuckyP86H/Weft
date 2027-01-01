"""Command line entry point: ``weft serve``, ``audit``, ``doctor`` and ``config ...``.

The only layer that reads the real environment, prints to a terminal, or
exits the process. Everything below it takes plain arguments.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from weft.audit import audit_report, describe
from weft.capture import INBOX_DIR
from weft.config import (
    ConfigError,
    read_inbox_dir,
    resolve_vault,
    save_inbox_dir,
    save_vault_path,
    user_config_path,
)
from weft.discovery import detect_vaults, obsidian_registry_path
from weft.doctor import OK, PROBLEM, client_setup, run_checks, server_command
from weft.reading import scrub_path
from weft.server import build_server
from weft.vault import Vault


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="weft", description="Weft: Obsidian MCP server")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the MCP server over stdio")
    serve.add_argument("--vault", help="vault directory (overrides env and config file)")

    audit_parser = sub.add_parser(
        "audit", help="list notes that already hold something secret-looking (changes nothing)"
    )
    audit_parser.add_argument("--vault", help="vault directory (overrides env and config file)")
    audit_parser.add_argument(
        "--show-paths", action="store_true", help="print real paths even if they look secret"
    )
    audit_parser.add_argument(
        "--json",
        action="store_true",
        help="print the report as JSON, for a script or a weekly check",
    )

    sub.add_parser(
        "doctor", help="check the setup and print what to paste into a Claude app (changes nothing)"
    )

    config = sub.add_parser("config", help="inspect or change Weft's settings")
    config_sub = config.add_subparsers(dest="config_command", required=True)
    config_sub.add_parser("show", help="print the resolved vault and where it came from")
    config_sub.add_parser("detect", help="list vaults Obsidian knows about on this machine")
    set_vault = config_sub.add_parser("set-vault", help="save the vault path for this user")
    set_vault.add_argument("path")
    set_inbox = config_sub.add_parser(
        "set-inbox", help="save the vault-relative folder captures go to"
    )
    set_inbox.add_argument("folder")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI. Returns the process exit code."""
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "serve":
            return _serve(args.vault)
        if args.command == "audit":
            return _audit(args.vault, show_paths=args.show_paths, as_json=args.json)
        if args.command == "doctor":
            return _doctor()
        return _config(args)
    except ConfigError as exc:
        print(f"weft: {exc}", file=sys.stderr)
        return 1


def _serve(cli_vault: str | None) -> int:
    config_path = user_config_path(must_exist=True)
    resolved = resolve_vault(cli_vault, os.environ, config_path)
    inbox_dir = read_inbox_dir(config_path) or INBOX_DIR
    print(
        f"weft: serving vault {resolved.path} (from {resolved.source}), "
        f"capturing into {inbox_dir}/",
        file=sys.stderr,
    )
    build_server(Vault(resolved.path), inbox_dir=inbox_dir).run("stdio")
    return 0


def _audit(cli_vault: str | None, *, show_paths: bool, as_json: bool = False) -> int:
    """Print the findings. Exit code 0: nothing found, 2: something to look at."""
    vault = Vault(resolve_vault(cli_vault, os.environ, user_config_path(must_exist=True)).path)
    # A terminal or pipe that can't show every character must not end the report early.
    sys.stdout.reconfigure(errors="backslashreplace")
    findings, checked = audit_report(vault)
    if as_json:
        # Same rule as the text report: paths are scrubbed unless asked for,
        # and no matched text ever appears.
        print(
            json.dumps(
                {
                    "checked": checked,
                    "files_to_look_at": len(findings),
                    "findings": [
                        {
                            "path": f.path if show_paths else scrub_path(f.path),
                            "in_name": list(f.in_name),
                            "lines": {category: list(at) for category, at in f.lines},
                            "not_read": f.not_read,
                        }
                        for f in findings
                    ],
                },
                ensure_ascii=False,
            )
        )
    else:
        for finding in findings:
            print(describe(finding, show_path=show_paths))
    print(
        f"weft: {len(findings)} file(s) to look at, {checked} text file(s) checked "
        f"in {vault.root}. Nothing was changed. "
        "Only text files are checked, and only for patterns Weft knows.",
        file=sys.stderr,
    )
    return 2 if findings else 0


def _doctor() -> int:
    """Print the checks. Exit code 0: Weft can serve, 1: something must be fixed first."""
    sys.stdout.reconfigure(errors="backslashreplace")
    problems = 0
    for check in run_checks(os.environ, user_config_path(must_exist=True)):
        problems += check.status == PROBLEM
        label = "ok" if check.status == OK else check.status.upper()
        print(f"{label:8} {check.text}")
    if problems:
        return 1
    print(f"\nTo connect a client:\n{client_setup(server_command())}")
    return 0


def _config(args: argparse.Namespace) -> int:
    if args.config_command == "set-vault":
        stored = save_vault_path(user_config_path(), Path(args.path))
        print(f"Saved vault: {stored}")
    elif args.config_command == "set-inbox":
        stored = save_inbox_dir(user_config_path(), args.folder)
        print(f"Saved inbox folder: {stored}/")
    elif args.config_command == "show":
        config_path = user_config_path(must_exist=True)
        resolved = resolve_vault(None, os.environ, config_path)
        inbox_dir = read_inbox_dir(config_path) or INBOX_DIR
        print(f"{resolved.path}\n  from {resolved.source}\n  captures go to {inbox_dir}/")
    elif args.config_command == "detect":
        vaults = detect_vaults(obsidian_registry_path())
        if not vaults:
            print("No Obsidian vaults found. Use: weft config set-vault /path/to/vault")
        for vault in vaults:
            print(vault)
    return 0
