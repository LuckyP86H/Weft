"""The vault as a safe filesystem boundary.

Every later feature (capture, search, link suggestions) touches the disk
through ``Vault``, which is what keeps the server inside the vault. It knows
nothing about MCP, scrubbing or note formats.
"""

from __future__ import annotations

import contextlib
import os
import unicodedata
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

# A vault-root file of rules for AI agents (frontmatter schema, folders,
# hubs). Weft does not interpret it; it hands it to the agent.
CONVENTIONS_FILE = "AGENTS.md"

# Files that hold text and sync with the vault. A plugin's data.json, a
# .canvas board or a stray .env can hold a key just as a note can, so
# ``weft audit`` looks at all of these; the MCP tools still read only notes.
TEXT_SUFFIXES = frozenset(
    ".md .txt .json .yaml .yml .toml .ini .cfg .canvas .base .csv .tsv"
    " .xml .html .htm .env".split()
)


def is_text_file(path: Path) -> bool:
    """True for a file ``weft audit`` should look inside."""
    return path.suffix.lower() in TEXT_SUFFIXES or path.name.lower().startswith(".env")


def _path_key(relative: str) -> str:
    """How excluded paths are compared: no case, one form for accented letters.

    On macOS and Windows ``security/x.md`` opens ``Security/x.md``. Elsewhere this
    may exclude a namesake too, which is the safe way to be wrong.
    """
    return unicodedata.normalize("NFC", relative).casefold()


class VaultError(Exception):
    """Base class for vault problems."""


class PathEscapeError(VaultError):
    """A requested path resolves outside the vault."""


@dataclass(frozen=True)
class VaultInfo:
    """A snapshot of the vault: where it is and what it holds."""

    root: str
    is_obsidian_vault: bool
    note_count: int
    conventions_file: str | None


class Vault:
    """A directory treated as the boundary: nothing escapes it."""

    def __init__(
        self, root: Path, *, excluded: Iterable[str] = (), redact_terms: Iterable[str] = ()
    ) -> None:
        """Open the folder ``root`` with the owner's privacy settings for it.

        Nothing under an ``excluded`` path exists as far as Weft is concerned.
        ``redact_terms`` are only carried here, for whoever scrubs its notes.
        """
        root = root.expanduser().resolve()
        if not root.is_dir():
            raise VaultError(f"Vault is not a directory: {root}")
        self.root = root
        self.excluded = tuple(excluded)
        self.redact_terms = tuple(redact_terms)
        self._excluded_keys = tuple(
            _path_key(path.replace("\\", "/")).strip("/") for path in self.excluded
        )

    def resolve(self, relative: str | Path) -> Path:
        """Map a vault-relative path to an absolute one, refusing escapes.

        Handles ``..`` segments, absolute paths and symlinks pointing outside.
        """
        candidate = (self.root / relative).resolve()
        if not candidate.is_relative_to(self.root):
            raise PathEscapeError(f"Path escapes the vault: {relative}")
        return candidate

    def is_excluded(self, relative: str) -> bool:
        """True when a vault-relative path is left out, for display decisions."""
        return self._is_excluded(self.root / relative)

    def _is_excluded(self, path: Path) -> bool:
        """True for an excluded path and everything under it."""
        key = _path_key(path.relative_to(self.root).as_posix())
        return any(
            key in (under, f"{under}.md") or key.startswith(f"{under}/")
            for under in self._excluded_keys
        )

    def _is_visible(self, path: Path) -> bool:
        """True for a path inside the vault that is neither hidden nor excluded.

        Dot folders are Obsidian's and other tools' own (``.obsidian``,
        ``.trash``, ``.git``), never user notes; Obsidian hides them too.
        ``..`` is refused by the same test: no vault-relative path needs it.
        """
        return (
            path.is_relative_to(self.root)
            and not any(part.startswith(".") for part in path.relative_to(self.root).parts)
            and not self._is_excluded(path)
        )

    def excluded_missing(self) -> list[str]:
        """Excluded entries that match nothing in the vault: likely typos.

        Compared the way exclusion itself compares (no case, one accent
        form, ``.md`` optional), so a working entry is never reported.
        """
        present = set()
        for folder, subfolders, files in self.root.walk():
            for name in subfolders + files:
                key = _path_key((folder / name).relative_to(self.root).as_posix())
                present.add(key)
                present.add(key.removesuffix(".md"))
        return [
            entry
            for entry, key in zip(self.excluded, self._excluded_keys, strict=True)
            if key.removesuffix(".md") not in present
        ]

    def locate(self, relative: str | Path) -> Path | None:
        """The real path of a visible file, or None for anything else.

        Both the path as given and the file it leads to must be visible, so a
        symlink can't reach outside the vault or into a hidden folder.
        """
        given = self.root / relative
        try:
            real = given.resolve()
            if self._is_visible(given) and self._is_visible(real) and real.is_file():
                return real
        except (OSError, ValueError):
            pass  # not a usable path at all, such as one with a NUL in it
        return None

    def _target_dir(self, directory: str) -> Path:
        """The folder to write into. A hidden or excluded one is refused,
        also behind a link: a note there could never be found again."""
        target = self.resolve(directory)
        if not self._is_visible(target):
            raise PathEscapeError("The inbox folder leads into a hidden or excluded folder")
        return target

    def _candidate_names(self, filename: str) -> Iterator[str]:
        """Yield ``filename``, then ``-2``, ``-3``, ... variants of its stem."""
        if Path(filename).name != filename:
            raise PathEscapeError(f"Filename must not contain a path: {filename}")
        stem, suffix = Path(filename).stem, Path(filename).suffix
        yield filename
        for attempt in range(2, 1000):
            yield f"{stem}-{attempt}{suffix}"

    def peek_unique(self, directory: str, filename: str) -> Path:
        """Return the path ``create_unique`` would use now, without creating it.

        A preview only: another writer may take the name before a real write.
        """
        target_dir = self._target_dir(directory)
        # A preview must fail where the real write would: if the inbox, or a
        # folder above it, is a file, no note can be created there.
        for ancestor in (target_dir, *target_dir.parents):
            if ancestor.exists():
                if not ancestor.is_dir():
                    raise VaultError("The inbox folder is blocked by a file")
                break
            if ancestor == self.root:
                break
        for name in self._candidate_names(filename):
            if not (target_dir / name).exists():
                return target_dir / name
        raise VaultError(f"Could not find a free name for {filename}")

    def create_unique(self, directory: str, filename: str, content: str) -> Path:
        """Create ``filename`` in ``directory`` without ever overwriting a file.

        On a name collision, ``-2``, ``-3``, ... is appended to the stem.
        Creation uses exclusive mode, so two writers cannot pick the same name.
        A failed write leaves no empty or partial note behind.
        """
        content.encode("utf-8")  # raises before anything touches the disk
        target_dir = self._target_dir(directory)
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in self._candidate_names(filename):
            path = target_dir / name
            try:
                handle = path.open("x", encoding="utf-8")
            except FileExistsError:
                continue
            try:
                with handle:
                    handle.write(content)
                    handle.flush()
                    # On disk before the capture is reported as done, so a
                    # crash cannot leave a name that search then finds empty.
                    os.fsync(handle.fileno())
            except BaseException:
                # Safe to delete: exclusive mode means this call created it.
                with contextlib.suppress(OSError):
                    path.unlink()
                raise
            return path
        raise VaultError(f"Could not find a free name for {filename}")

    def iter_notes(self) -> Iterator[Path]:
        """Yield every markdown note once, in path order, skipping hidden ones.

        Symlinks are never listed: the target is either a note that is listed
        under its own path, or something Weft must not read.
        """
        for path in self._walk_files(hidden=False, suffixes={".md"}):
            if self.locate(path) == path:
                yield path

    def iter_all_text(self) -> Iterator[Path]:
        """Every text file, hidden folders included. Only for ``weft audit``."""
        for path in self._walk_files(hidden=True, suffixes=TEXT_SUFFIXES):
            if path.is_file() and not path.is_symlink():
                yield path

    def iter_unchecked(self) -> Iterator[tuple[Path, str]]:
        """What ``iter_all_text`` can't see into, with the reason.

        A link to something inside the vault is fine: that is checked under
        its own path. A broken link is listed too: silence would read as
        "checked", and what it pointed at may still sync from elsewhere.
        """
        closed: list[OSError] = []
        found: list[tuple[Path, str]] = []
        for folder, subfolders, files in self.root.walk(on_error=closed.append):
            for path in (folder / name for name in sorted(subfolders + files)):
                if not path.is_symlink() or not (is_text_file(path) or path.is_dir()):
                    continue
                if not path.exists():
                    found.append((path, "a broken link"))
                elif not path.resolve().is_relative_to(self.root):
                    found.append((path, "a link that leaves the vault"))
        found += [(Path(error.filename), "a folder that can't be opened") for error in closed]
        yield from sorted(found)

    def _walk_files(self, *, hidden: bool, suffixes: frozenset[str] | set[str]) -> list[Path]:
        found: list[Path] = []
        for folder, subfolders, files in self.root.walk():
            if not hidden:
                subfolders[:] = [name for name in subfolders if self._is_visible(folder / name)]
            found += [
                folder / name
                for name in files
                if Path(name).suffix.lower() in suffixes or name.lower().startswith(".env")
            ]
        return sorted(found)

    @property
    def is_obsidian_vault(self) -> bool:
        """True when the directory looks like an Obsidian vault."""
        return (self.root / ".obsidian").is_dir()

    @property
    def conventions_path(self) -> Path | None:
        """The vault's ``AGENTS.md``, if it has one that Weft may read."""
        return self.locate(CONVENTIONS_FILE)

    def info(self, note_count: int | None = None) -> VaultInfo:
        """Summarize the vault: path, Obsidian check, note count, conventions file.

        ``note_count`` may be passed by a caller that has just counted the
        notes itself, so the vault is not walked twice for one answer.
        """
        return VaultInfo(
            root=str(self.root),
            is_obsidian_vault=self.is_obsidian_vault,
            note_count=sum(1 for _ in self.iter_notes()) if note_count is None else note_count,
            conventions_file=CONVENTIONS_FILE if self.conventions_path else None,
        )
