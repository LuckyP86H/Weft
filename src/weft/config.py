"""Where is the vault? Resolve it at startup, never hard-code it.

Weft has no built-in vault location, so moving to a new machine means
re-pointing one setting, not editing code. The path is looked up in this order
(first hit wins):

1. ``--vault`` CLI flag
2. ``WEFT_VAULT`` environment variable
3. the user config file (``weft config set-vault <path>`` writes it)

If none is set, resolution fails with instructions. It never guesses.

The same file can also name the folder captures go to (``inbox_dir``, set by
``weft config set-inbox``), relative to the vault so it moves with it, and what
the agent must not see: words to redact (``redact_terms``) and folders or notes
to leave out (``excluded``). That list of sensitive words never goes into the
vault, where syncing or publishing would give away the very words it hides.

This module only answers "where". It knows nothing about MCP or what is
inside the vault. Every input (env, config path) is passed in, so tests need no
patching of globals.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePath

ENV_VAULT = "WEFT_VAULT"
ENV_CONFIG = "WEFT_CONFIG"
_TEXT_KEYS = ("vault_path", "inbox_dir")
_LIST_KEYS = ("redact_terms", "excluded")
KNOWN_KEYS = _TEXT_KEYS + _LIST_KEYS


class ConfigError(Exception):
    """Raised when the settings are missing or unusable."""


@dataclass(frozen=True)
class ResolvedVault:
    """A vault directory plus a human-readable note of where it came from."""

    path: Path
    source: str  # human-readable origin, e.g. "--vault flag"


def user_config_path(env: Mapping[str, str] | None = None, *, must_exist: bool = False) -> Path:
    """Per-user config file. ``WEFT_CONFIG`` overrides the location.

    With ``must_exist`` a file named by ``WEFT_CONFIG`` has to be there: a typo
    in that path would otherwise drop its settings without a word. The default
    location may always be absent.
    """
    env = os.environ if env is None else env
    if ENV_CONFIG in env and not env[ENV_CONFIG].strip():
        # Set but empty is a typo, not "use the default": the settings it was
        # meant to point at would be dropped without a word.
        raise ConfigError(f"{ENV_CONFIG} is set but empty. Give it a file path, or unset it.")
    if override := env.get(ENV_CONFIG):
        path = Path(override).expanduser()
        if must_exist and not path.is_file():
            raise ConfigError(
                f"{ENV_CONFIG} points at a file that does not exist: {path}\n"
                "Fix the path, or create the file with: weft config set-vault /path/to/vault"
            )
        return path
    if sys.platform == "win32":
        base = Path(env.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    else:
        base = Path(env.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "weft" / "config.json"


def read_user_config(config_path: Path) -> dict:
    """Return the settings, or ``{}`` if there is no file. Unknown keys are an error.

    A misspelled ``inbox_dir`` would otherwise file captures in the wrong place.
    """
    data = _load(config_path)
    for key in _TEXT_KEYS:
        if key in data and not (isinstance(data[key], str) and data[key].strip()):
            raise ConfigError(
                f"{config_path}: {key} must be a non-empty string. "
                "Fix it by hand, or save it again with weft config."
            )
    for key in _LIST_KEYS:
        value = data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            # The value is not repeated: it may be the very words to hide.
            raise ConfigError(f"{config_path}: {key} must be a list of strings.")
    if unknown := [key for key in data if key not in KNOWN_KEYS]:
        raise ConfigError(
            f"{config_path} has an unknown key: {', '.join(map(repr, unknown))}. "
            f"Known keys: {', '.join(KNOWN_KEYS)}"
        )
    return data


def _load(config_path: Path) -> dict:
    """Parse the config file as it is, unknown keys included."""
    try:
        text = config_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError) as exc:
        # A directory, an unreadable file or bytes that are not UTF-8: say so
        # in one line instead of crashing with a traceback at startup.
        raise ConfigError(f"{config_path} cannot be read: {exc.strerror or exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{config_path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{config_path} must contain a JSON object")
    return data


def save_vault_path(config_path: Path, vault: Path) -> Path:
    """Validate ``vault`` and persist it in the user config. Returns the path stored."""
    vault = _validate_dir(vault, source="the path you gave")
    _save_key(config_path, "vault_path", str(vault))
    return vault


def read_inbox_dir(config_path: Path) -> str | None:
    """The saved capture folder (vault-relative, POSIX), or ``None`` if unset."""
    stored = read_user_config(config_path).get("inbox_dir")
    if stored is None:
        return None
    return _validate_inbox_dir(stored, f"config file {config_path}")


def save_inbox_dir(config_path: Path, inbox_dir: str) -> str:
    """Validate ``inbox_dir`` and persist it in the user config. Returns the value stored.

    Only the shape is checked here (relative, no ``..``, not hidden); the vault
    boundary still guards every write, and the folder is created on first capture.
    """
    inbox_dir = _validate_inbox_dir(inbox_dir, "the folder you gave")
    _save_key(config_path, "inbox_dir", inbox_dir)
    return inbox_dir


def read_redact_terms(config_path: Path) -> tuple[str, ...]:
    """The words to redact, besides what Weft recognises by itself."""
    stored = read_user_config(config_path).get("redact_terms", [])
    return tuple(_validate_term(term) for term in stored)


def read_excluded(config_path: Path) -> tuple[str, ...]:
    """Vault-relative folders and notes the agent must not see (POSIX)."""
    source = f"config file {config_path}"
    stored = read_user_config(config_path).get("excluded", [])
    return tuple(_validate_excluded(path, source) for path in stored)


def add_redact_terms(config_path: Path, terms: Sequence[str]) -> int:
    """Add words to redact. Returns how many there are now."""
    return len(_add(config_path, "redact_terms", [_validate_term(term) for term in terms]))


def remove_redact_terms(config_path: Path, terms: Sequence[str]) -> int:
    """Take words off the list. Returns how many are left."""
    return len(_remove(config_path, "redact_terms", terms, _validate_term))


def add_excluded(config_path: Path, paths: Sequence[str]) -> list[str]:
    """Leave out folders or notes. Returns the whole list."""
    valid = [_validate_excluded(path, "the path you gave") for path in paths]
    return _add(config_path, "excluded", valid)


def remove_excluded(config_path: Path, paths: Sequence[str]) -> list[str]:
    """Stop leaving out folders or notes. Returns what is still left out."""
    return _remove(
        config_path, "excluded", paths, lambda path: _validate_excluded(path, "the path you gave")
    )


def _stored(config_path: Path, key: str) -> list[str]:
    """The stored list, validated and normalised the way reads see it.

    A hand-edited entry ("Project  Falcon", "Security/", a duplicate in
    another case) must not survive a write unchanged: it would count twice,
    refuse removal by its normal spelling, or keep the server from starting.
    """
    validate = _validate_term if key == "redact_terms" else (
        lambda path: _validate_excluded(path, f"config file {config_path}")
    )
    merged: dict[str, str] = {}
    for value in read_user_config(config_path).get(key, []):
        checked = validate(value)
        merged.setdefault(checked.casefold(), checked)
    return list(merged.values())


def _add(config_path: Path, key: str, values: list[str]) -> list[str]:
    """Add to a list setting, skipping what is there already in another case."""
    merged = {value.casefold(): value for value in _stored(config_path, key)}
    for value in values:
        merged.setdefault(value.casefold(), value)
    _save_key(config_path, key, list(merged.values()))
    return list(merged.values())


def _remove(
    config_path: Path, key: str, values: Sequence[str], validate: Callable[[str], str]
) -> list[str]:
    """Remove from a list setting. All of ``values`` must be in it, or nothing changes:
    a typo would otherwise look like success."""
    stored = _stored(config_path, key)
    wanted = {validate(value).casefold() for value in values}
    if missing := wanted - {value.casefold() for value in stored}:
        raise ConfigError(f"{len(missing)} of these are not in {key}. Nothing was changed.")
    left = [value for value in stored if value.casefold() not in wanted]
    _save_key(config_path, key, left)
    return left


def _save_key(config_path: Path, key: str, value: str | list[str]) -> None:
    """Set one key in the user config, keeping the others, even unknown ones.

    The new file is written beside the old one and renamed over it, so a
    crash or a full disk mid-write leaves the old settings, not half a file.
    Only this user may read it: the temporary file starts at mode 0600, and
    the rename carries that mode onto the config file itself. A symlink at
    the config path is replaced, not followed, so saving can never chmod or
    overwrite some other file it happened to point at.
    """
    data = _load(config_path)
    data[key] = value
    try:
        config_path.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(
            dir=config_path.parent, prefix=".config-", suffix=".tmp"
        )
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, config_path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise
        config_path.chmod(0o600)
    except OSError as exc:
        raise ConfigError(f"{config_path} cannot be written: {exc.strerror or exc}") from exc


def resolve_vault(
    cli_vault: str | None,
    env: Mapping[str, str],
    config_path: Path,
) -> ResolvedVault:
    """Find the vault directory using the precedence documented above."""
    if cli_vault is not None:
        if not cli_vault.strip():
            raise ConfigError("--vault was given an empty path. Give it a folder, or leave it out.")
        return ResolvedVault(_validate_dir(Path(cli_vault), "--vault flag"), "--vault flag")
    if ENV_VAULT in env and not env[ENV_VAULT].strip():
        raise ConfigError(f"{ENV_VAULT} is set but empty. Give it a folder, or unset it.")
    if env_vault := env.get(ENV_VAULT):
        source = f"{ENV_VAULT} environment variable"
        return ResolvedVault(_validate_dir(Path(env_vault), source), source)
    if stored := read_user_config(config_path).get("vault_path"):
        source = f"config file {config_path}"
        return ResolvedVault(_validate_dir(Path(stored), source), source)
    raise ConfigError(
        "No vault configured. Point Weft at your Obsidian vault with one of:\n"
        "  weft config set-vault /path/to/vault     (saved for this user)\n"
        f"  {ENV_VAULT}=/path/to/vault                 (environment variable)\n"
        "  weft serve --vault /path/to/vault        (per launch)\n"
        "Not sure where it is? Run: weft config detect"
    )


def _validate_inbox_dir(value: str, source: str) -> str:
    # A Windows spelling typed on any system means the same folder.
    path = PurePath(value.strip().replace("\\", "/"))
    if not path.parts or path.is_absolute() or ".." in path.parts:
        raise ConfigError(
            f"Inbox folder from {source} must be a folder inside the vault, "
            f"like \"Inbox & Thoughts\": {value!r}"
        )
    if any(part.startswith(".") for part in path.parts):
        raise ConfigError(
            f"Inbox folder from {source} is hidden (a name starting with a dot), "
            f"so search would never find the notes in it: {value!r}"
        )
    return path.as_posix()


def _validate_term(term: str) -> str:
    """A term of two letters or digits at least. Errors don't repeat it."""
    term = " ".join(term.split())
    if sum(ch.isalnum() for ch in term) < 2:
        raise ConfigError("A redact_terms entry needs at least two letters or digits.")
    return term


def _validate_excluded(value: str, source: str) -> str:
    # A Windows spelling typed on any system means the same folder.
    path = PurePath(value.strip().replace("\\", "/"))
    if not path.parts or path.is_absolute() or ".." in path.parts:
        raise ConfigError(
            f"An excluded path from {source} must be a folder or note inside the vault, "
            f"like \"Security\" or \"Journal/Private.md\": {value!r}"
        )
    return path.as_posix()


def _validate_dir(path: Path, source: str) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.is_dir():
        raise ConfigError(f"Vault from {source} is not a directory: {resolved}")
    return resolved
