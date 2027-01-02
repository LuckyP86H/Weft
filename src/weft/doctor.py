"""``weft doctor``: is Weft set up so that a Claude app can use it?

Setup problems otherwise show up as a server that won't start, seen only in a
client's log. Each check says what it found and, when something is wrong, what
to do. It writes nothing. Like ``weft audit`` it is for the owner's terminal,
so it prints real paths.
"""

from __future__ import annotations

import json
import os
import shlex
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from weft.capture import INBOX_DIR, inbox_problem
from weft.config import (
    ENV_CONFIG,
    ENV_VAULT,
    ConfigError,
    read_excluded,
    read_inbox_dir,
    read_redact_terms,
    resolve_vault,
)
from weft.reading import note_counts, scrub_path
from weft.recent import count_captures
from weft.vault import Vault, VaultError

OK, WARNING, PROBLEM = "ok", "warning", "problem"


@dataclass(frozen=True)
class Check:
    """One thing looked at: ``ok``, ``warning`` or ``problem``, and what was found."""

    status: str
    text: str


def server_command(python: str = sys.executable) -> list[str]:
    """The command a client should run: this installation's ``weft``, by full path.

    A Claude app starts servers with its own short PATH, so a bare ``weft`` or
    ``uv`` may not be found there.
    """
    for name in ("weft", "weft.exe"):
        script = Path(python).with_name(name)
        if script.is_file() and os.access(script, os.X_OK):
            return [str(script), "serve"]
    return [python, "-m", "weft", "serve"]


def client_setup(command: list[str], env: Mapping[str, str] | None = None) -> str:
    """What to paste to connect Claude Code or Claude Desktop.

    ``env`` carries the settings only this terminal has (``WEFT_VAULT``,
    ``WEFT_CONFIG``): pasted without them, the client would serve a different
    vault, or none, and lose the privacy settings with it.
    """
    env = dict(env or {})
    server: dict = {"command": command[0], "args": command[1:]}
    if env:
        server["env"] = env
    desktop = {"mcpServers": {"weft": server}}
    flags = "".join(f" -e {shlex.quote(f'{name}={value}')}" for name, value in env.items())
    return (
        "Claude Code:\n"
        f"  claude mcp add --transport stdio --scope user weft{flags} -- {shlex.join(command)}\n"
        "Claude Desktop, in claude_desktop_config.json (merge it into any "
        "mcpServers already there):\n"
        f"  {json.dumps(desktop, ensure_ascii=False)}"
    )


def check_python(version: tuple = tuple(sys.version_info)) -> Check:
    """A pre-release Python runs Weft, but its bugs look like Weft's."""
    shown = ".".join(map(str, version[:3]))
    if version[3] != "final":
        return Check(WARNING, f"Python {shown} is a {version[3]} version. Install the final one.")
    return Check(OK, f"Python {shown}")


def run_checks(
    env: Mapping[str, str], config_path: Path, cli_vault: str | None = None
) -> Iterator[Check]:
    """Check the setup in the order the server uses it; stop where it would stop."""
    yield check_python()
    try:
        resolved = resolve_vault(cli_vault, env, config_path)
        inbox_dir = read_inbox_dir(config_path) or INBOX_DIR
        vault = Vault(
            resolved.path,
            excluded=read_excluded(config_path),
            redact_terms=read_redact_terms(config_path),
        )
    except (ConfigError, VaultError) as exc:
        yield Check(PROBLEM, str(exc))
        return
    shown_root = scrub_path(str(vault.root), vault.redact_terms)
    yield Check(OK, f"Vault: {shown_root} (from {resolved.source})")
    for name in (ENV_VAULT, ENV_CONFIG):
        if name in env:
            yield Check(
                WARNING,
                f"{name} is set in this terminal. A Claude app may not see it, so "
                "the setup below carries it; weft config set-vault saves it instead.",
            )
    if not vault.is_obsidian_vault:
        yield Check(
            WARNING, "It has no .obsidian folder. Is it the vault itself, not a folder above it?"
        )
    yield _check_inbox(vault, inbox_dir)
    yield from _check_privacy(vault)
    total, withheld = note_counts(vault)
    yield Check(OK if total else WARNING, f"Notes Weft can see: {total}")
    if withheld:
        yield Check(
            WARNING,
            f"{withheld} of them left out of every result, because the path looks like it "
            "holds a secret, an email, a phone number or one of your terms. To see which: "
            "weft audit --show-paths",
        )
    if vault.conventions_path:
        yield Check(OK, "AGENTS.md found: Claude can read the vault's conventions")
    counts = count_captures(vault)
    yield Check(
        OK,
        f"Captured by Weft: {counts.notes} note(s) on {counts.days} day(s), "
        f"{counts.in_chinese} with Chinese text",
    )


def _check_privacy(vault: Vault) -> Iterator[Check]:
    """What the owner hides. Terms are counted, not shown: this may get pasted somewhere."""
    yield Check(OK, f"Your own redact_terms: {len(vault.redact_terms)}")
    if vault.excluded:
        shown = ", ".join(scrub_path(path, vault.redact_terms) for path in vault.excluded)
        yield Check(OK, f"Left out: {shown}")
    for path in vault.excluded_missing():
        shown = scrub_path(path, vault.redact_terms)
        yield Check(WARNING, f"Left out, but not in the vault: {shown}. Is it spelled right?")


def _check_inbox(vault: Vault, inbox_dir: str) -> Check:
    """Would a capture land? Asked without writing anything."""
    shown = "..." if vault.is_excluded(inbox_dir) else scrub_path(inbox_dir, vault.redact_terms)
    if problem := inbox_problem(vault, inbox_dir):
        return Check(PROBLEM, f"Inbox {shown}/: {problem}. Pick another: weft config set-inbox")
    folder = existing = vault.resolve(inbox_dir)
    while not existing.exists():
        existing = existing.parent
    if not os.access(existing, os.W_OK | os.X_OK):
        return Check(PROBLEM, f"Inbox {shown}/: no permission to write in {existing}")
    if existing != folder:
        return Check(OK, f"Inbox: {shown}/ (the first capture creates it)")
    return Check(OK, f"Inbox: {shown}/")
