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
from weft.capture import INBOX_DIR, inbox_problem
from weft.config import (
    ConfigError,
    ResolvedVault,
    add_excluded,
    add_redact_terms,
    read_excluded,
    read_inbox_dir,
    read_redact_terms,
    remove_excluded,
    remove_redact_terms,
    resolve_vault,
    save_inbox_dir,
    save_vault_path,
    user_config_path,
)
from weft.discovery import detect_vaults, obsidian_registry_path
from weft.doctor import OK, PROBLEM, client_setup, run_checks, server_command
from weft.reading import scrub_path
from weft.server import build_server
from weft.vault import Vault, VaultError


_RESTART = "Restart the Claude app, or its weft server, to use it."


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

    doctor_parser = sub.add_parser(
        "doctor", help="check the setup and print what to paste into a Claude app (changes nothing)"
    )
    doctor_parser.add_argument("--vault", help="vault directory (overrides env and config file)")

    config = sub.add_parser("config", help="inspect or change Weft's settings")
    config_sub = config.add_subparsers(dest="config_command", required=True)
    show = config_sub.add_parser("show", help="print the resolved vault and the other settings")
    show.add_argument("--terms", action="store_true", help="also print your redact_terms")
    config_sub.add_parser("detect", help="list vaults Obsidian knows about on this machine")
    set_vault = config_sub.add_parser("set-vault", help="save the vault path for this user")
    set_vault.add_argument("path")
    set_inbox = config_sub.add_parser(
        "set-inbox", help="save the vault-relative folder captures go to"
    )
    set_inbox.add_argument("folder")
    for name, text in (
        ("add-term", "redact a word of your own: a company, a project, a person"),
        ("remove-term", "stop redacting a word"),
    ):
        terms = config_sub.add_parser(name, help=text)
        terms.add_argument(
            "terms", nargs="*", help="without any, they are read from the terminal, one a line"
        )
    for name, text in (
        ("exclude", "hide a folder or note of the vault from the agent"),
        ("include", "stop hiding a folder or note"),
    ):
        paths = config_sub.add_parser(name, help=text)
        paths.add_argument("paths", nargs="+", help="relative to the vault, such as Security")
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
            return _doctor(args.vault)
        return _config(args)
    except ConfigError as exc:
        print(f"weft: {exc}", file=sys.stderr)
        return 1


def _open_vault(cli_vault: str | None) -> tuple[Vault, ResolvedVault, Path]:
    """The vault with the owner's privacy settings on it. The only way commands open one."""
    config_path = user_config_path(must_exist=True)
    resolved = resolve_vault(cli_vault, os.environ, config_path)
    vault = Vault(
        resolved.path,
        excluded=read_excluded(config_path),
        redact_terms=read_redact_terms(config_path),
    )
    return vault, resolved, config_path


def _serve(cli_vault: str | None) -> int:
    vault, resolved, config_path = _open_vault(cli_vault)
    inbox_dir = read_inbox_dir(config_path) or INBOX_DIR
    if problem := inbox_problem(vault, inbox_dir):
        shown = "..." if vault.is_excluded(inbox_dir) else scrub_path(inbox_dir, vault.redact_terms)
        raise ConfigError(f"Captures can't go to {shown}/: {problem}. See: weft doctor")
    for missing in vault.excluded_missing():
        print(
            f"weft: warning: excluded {scrub_path(missing, vault.redact_terms)} "
            "matches nothing in the vault; is it spelled right? See: weft doctor",
            file=sys.stderr,
        )
    print(
        f"weft: serving vault {resolved.path} (from {resolved.source}), "
        f"capturing into {inbox_dir}/, {len(vault.redact_terms)} term(s) of your own redacted, "
        f"{len(vault.excluded)} path(s) left out",
        file=sys.stderr,
    )
    build_server(vault, inbox_dir=inbox_dir).run("stdio")
    return 0


def _audit(cli_vault: str | None, *, show_paths: bool, as_json: bool = False) -> int:
    """Print the findings. Exit code 0: nothing found, 2: something to look at."""
    vault, _, _ = _open_vault(cli_vault)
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
                            "path": f.path
                            if show_paths
                            else scrub_path(f.path, vault.redact_terms),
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
            print(describe(finding, vault.redact_terms, show_path=show_paths))
    print(
        f"weft: {len(findings)} file(s) to look at, {checked} text file(s) checked "
        f"in {vault.root}. Nothing was changed. "
        "Only text files are checked, and only for patterns Weft knows.",
        file=sys.stderr,
    )
    return 2 if findings else 0


def _doctor(cli_vault: str | None = None) -> int:
    """Print the checks. Exit code 0: Weft can serve, 1: something must be fixed first."""
    sys.stdout.reconfigure(errors="backslashreplace")
    problems = 0
    for check in run_checks(os.environ, user_config_path(must_exist=True), cli_vault):
        problems += check.status == PROBLEM
        label = "ok" if check.status == OK else check.status.upper()
        print(f"{label:8} {check.text}")
    if problems:
        return 1
    command = server_command()
    if cli_vault:
        command = [*command, "--vault", str(Path(cli_vault).expanduser().resolve())]
    # Full paths: the app starts the server in a folder of its own choosing.
    env = {
        name: str(Path(os.environ[name]).expanduser().resolve())
        for name in ("WEFT_VAULT", "WEFT_CONFIG")
        if name in os.environ
    }
    if cli_vault:
        env.pop("WEFT_VAULT", None)
    print(f"\nTo connect a client:\n{client_setup(command, env)}")
    return 0


def _ask_for_terms() -> list[str]:
    """Read terms from stdin, so that they don't end up in the shell's history."""
    if sys.stdin.isatty():
        print("One term per line. End with Ctrl-D on an empty line.", file=sys.stderr)
    if terms := [line for line in sys.stdin.read().splitlines() if line.strip()]:
        return terms
    raise ConfigError("No terms were given.")


def _config(args: argparse.Namespace) -> int:
    if args.config_command == "set-vault":
        stored = save_vault_path(user_config_path(), Path(args.path))
        print(f"Saved vault: {stored}")
        _warn_if_broken()
    elif args.config_command == "set-inbox":
        stored = save_inbox_dir(user_config_path(), args.folder)
        print(f"Saved inbox folder: {stored}/")
        _warn_if_broken()
    elif args.config_command == "show":
        vault, resolved, config_path = _open_vault(None)
        inbox_dir = read_inbox_dir(config_path) or INBOX_DIR
        shown_root = scrub_path(str(resolved.path), vault.redact_terms)
        shown_inbox = scrub_path(inbox_dir, vault.redact_terms)
        print(f"{shown_root}\n  from {resolved.source}\n  captures go to {shown_inbox}/")
        shown = ", ".join(scrub_path(path, vault.redact_terms) for path in vault.excluded)
        print(f"  left out: {shown or 'nothing'}")
        print(f"  your own redact_terms: {len(vault.redact_terms)}")
        if args.terms:
            print("\n".join(f"    {term}" for term in vault.redact_terms))
    elif args.config_command in ("add-term", "remove-term"):
        change = add_redact_terms if args.config_command == "add-term" else remove_redact_terms
        count = change(user_config_path(), args.terms or _ask_for_terms())
        print(f"Saved: {count} term(s) in redact_terms. {_RESTART}")
        _warn_if_broken()
    elif args.config_command in ("exclude", "include"):
        change = add_excluded if args.config_command == "exclude" else remove_excluded
        left_out = change(user_config_path(), args.paths)
        shown = ", ".join(scrub_path(path, _terms()) for path in left_out)
        print(f"Left out now: {shown or 'nothing'}. {_RESTART}")
        _warn_if_broken()
    elif args.config_command == "detect":
        vaults = detect_vaults(obsidian_registry_path())
        if not vaults:
            print("No Obsidian vaults found. Use: weft config set-vault /path/to/vault")
        for vault in vaults:
            print(vault)
    return 0


def _terms() -> tuple[str, ...]:
    try:
        return read_redact_terms(user_config_path(must_exist=True))
    except ConfigError:
        return ()


def _warn_if_broken() -> None:
    """Say now, while the user has context, if a saved setting breaks serving.

    A term matching the inbox, an excluded inbox or a mistyped exclusion
    otherwise surfaces only as a server that refuses to start, or never.
    """
    try:
        vault, _, config_path = _open_vault(None)
    except (ConfigError, VaultError):
        return  # no vault yet: doctor names that when it matters
    inbox_dir = read_inbox_dir(config_path) or INBOX_DIR
    if problem := inbox_problem(vault, inbox_dir):
        shown = "..." if vault.is_excluded(inbox_dir) else scrub_path(inbox_dir, vault.redact_terms)
        print(
            f"weft: warning: captures can't go to {shown}/: {problem}. "
            "The server will refuse to start until this is fixed.",
            file=sys.stderr,
        )
    for missing in vault.excluded_missing():
        shown = scrub_path(missing, vault.redact_terms)
        print(
            f"weft: warning: excluded {shown} matches nothing in the vault; "
            "is it spelled right? It is saved anyway, for a folder still to come.",
            file=sys.stderr,
        )
