"""The one place Weft reads text from the vault: whole file in, scrubbed text out.

The vault may hold notes that were never captured through Weft (a credentials
cheatsheet, say), and whatever a tool returns goes to the agent and on to its
model provider. So raw text never leaves this module (``weft audit``, which
reports to the owner's terminal, is the one exception). The scrubber sees the
whole file, not an excerpt: it needs the surrounding lines to recognise a
private key, or a password written on the line after its label.

Names count as text too. A note whose vault-relative path the scrubber would
change is *withheld*: it is left out of every result and only counted.

Scrubbed text is kept in memory (``weft.cache``) until the file changes.

One bad file must not break a call, so unreadable, binary and oversized files
are skipped. Plain Python over ``Vault``, with no ``mcp`` import.
"""

from __future__ import annotations

import os
import re
import stat
import unicodedata
from collections.abc import Iterator, Sequence
from functools import lru_cache
from pathlib import Path

from weft.cache import ScrubbedNotes, version_of
from weft.scrub import normalise, scrub
from weft.vault import Vault, VaultError

# Far above any hand-written note. Scrubbing takes about a second at this
# size, so a bigger file (a pasted log, an export) would stall every search.
MAX_NOTE_BYTES = 2 * 1024 * 1024

# What the scrubber leaves behind: its markers (or the start of a broken one),
# and the counts a captured note lists in its frontmatter. They say that
# something was removed, not what the note is about.
REDACTION_MARKER = re.compile(
    r'\[REDACTED:(?:\w+\])?|\{ category: "\w+", count: \d+ \}'
)
# A note saved on Windows, or with a byte-order mark, still has frontmatter.
# [[Note]], [[folder/Note|alias]], [[Note#heading]]: the part that names the note.
_WIKILINK = re.compile(r"\[\[([^\]|#^]+)[^\]]*\]\]")
# One page of a long note. Chinese runs at about a token a character, so this
# stays well inside what clients accept as one tool result.
PAGE_CHARS = 10_000
_MAX_NAMESAKES_SHOWN = 5
_FRONTMATTER = re.compile(r"\A\ufeff?---\r?\n.*?\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
_CACHE = ScrubbedNotes()


class NoteNotFoundError(VaultError):
    """``note_path`` does not name a note Weft may read."""


class ReadError(Exception):
    """A file Weft will not use, with the reason in words."""


def fold(text: str) -> str:
    """Lowercase ``text`` one character for one, so positions stay valid.

    ``str.lower`` turns ``İ`` into two characters, the only one it does that
    to, and picks between two forms of the Greek sigma by context.
    """
    return text.replace("İ", "i").lower().replace("ς", "σ")


def name_key(name: str) -> str:
    """How note names are compared: no case, and one form for accented letters.

    macOS may hand back ``é`` as two characters where the agent sends one.
    """
    return fold(unicodedata.normalize("NFC", name))


def body_start(text: str) -> int:
    """Where the body begins: after a leading YAML frontmatter block, or at 0."""
    match = _FRONTMATTER.match(text)
    return match.end() if match else 0


def scrub_path(shown: str, terms: Sequence[str]) -> str:
    """Scrub a vault-relative path: name by name, then as a whole.

    On its own because ``/`` before a number, or ``.md`` after it, reads as part
    of a link or an identifier in running text, and would hide a phone number.
    """
    bare, dot, suffix = shown.rpartition(".md")
    if suffix:  # ".md" is not the ending
        bare, dot = shown, ""
    names = [scrub(name, terms).scrubbed_text for name in (bare or suffix).split("/")]
    joined = scrub("/".join(names) + dot, terms).scrubbed_text
    if joined != shown:
        return joined
    # A term split by the folders themselves ("Project/Falcon.md") is still
    # the term: the separator is the filesystem's, not the writer's prose.
    # Only for terms: numbers in nested date folders would read as a phone number.
    spaced = scrub(" ".join(names), terms)
    found = any(redaction.category == "term" for redaction in spaced.redactions)
    return spaced.scrubbed_text + dot if found else joined


def _is_withheld(vault: Vault, path: Path) -> bool:
    """True when showing this note's path or ``[[name]]`` could show a secret."""
    return _is_sensitive_path(path.relative_to(vault.root).as_posix(), vault.redact_terms)


@lru_cache(maxsize=50_000)
def _is_sensitive_path(shown: str, terms: tuple[str, ...]) -> bool:
    # A badly encoded file name is not valid text, so it can't be sent at all.
    return scrub_path(shown, terms) != shown or any("\ud800" <= ch <= "\udfff" for ch in shown)


def shareable_notes(vault: Vault) -> Iterator[Path]:
    """Every note whose path may be shown to the agent."""
    return (path for path in vault.iter_notes() if not _is_withheld(vault, path))


def note_counts(vault: Vault) -> tuple[int, int]:
    """How many notes there are, and how many are withheld. Never says which.

    One walk for both numbers: ``weft_vault_info`` used to walk the vault
    twice, resolving and scrubbing every path each time.
    """
    total = withheld = 0
    for path in vault.iter_notes():
        total += 1
        withheld += _is_withheld(vault, path)
    return total, withheld


def _read_raw(path: Path) -> tuple[str, os.stat_result]:
    """The whole file as text and its status when opened, or ``ReadError`` when it can't be used.

    The file is opened without following a link and read with a hard cap, so
    a note swapped for a symlink or a huge file between being listed and
    being read still can't carry text across the boundary or stall a call.
    A pipe or device named like a note is refused, not waited on.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        handle = os.open(path, flags)
    except OSError:
        raise ReadError("unreadable") from None
    try:
        status = os.fstat(handle)
        if not stat.S_ISREG(status.st_mode):
            raise ReadError("unreadable")
        chunks = []
        remaining = MAX_NOTE_BYTES + 1
        while remaining > 0 and (chunk := os.read(handle, min(remaining, 65536))):
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        raise ReadError("unreadable") from None
    finally:
        os.close(handle)
    if remaining == 0:
        raise ReadError(f"larger than {MAX_NOTE_BYTES // 1024**2} MiB")
    # errors="replace": a stray bad byte should not hide the whole note.
    raw = b"".join(chunks).decode("utf-8-sig", errors="replace")
    if "\0" in raw:
        # The scrubber can't recognise anything in it.
        raise ReadError("binary, or not UTF-8")
    return raw, status


def _read_scrubbed(
    path: Path, terms: tuple[str, ...], containing: Sequence[str] = ()
) -> str | None:
    """The whole file, scrubbed, or None when it can't be used.

    ``containing`` (already folded, no whitespace) skips the slow scrub for a
    file that has none of these terms. That can't change an answer: scrubbing
    only swaps spans for markers, so a term found between markers is in the
    raw text too. The reverse is not true, so a file that does contain a term
    must still be searched in its scrubbed form. (It does show in the time taken,
    by milliseconds. Reading that needs a client far more precise than an agent.)
    A note scrubbed before is returned from memory, with or without the term.
    """
    if (kept := _CACHE.get(path, terms)) is not None:
        return kept
    try:
        raw, status = _read_raw(path)
    except ReadError:
        return None
    if containing:
        folded = fold(normalise(raw))
        if not any(term in folded for term in containing):
            return None
    text = scrub(raw, terms).scrubbed_text
    # Only keep it if the file is still the one that was read: an edit during
    # the scrub would otherwise be cached under the old version.
    try:
        unchanged = version_of(os.lstat(path)) == version_of(status)
    except OSError:
        unchanged = False
    if unchanged:
        _CACHE.put(path, terms, status, text)
    return text


def clear_cache() -> None:
    """Forget every scrubbed note kept in memory (benchmarks, tests)."""
    _CACHE.clear()


def _unchanged_since(path: Path, moment: float) -> bool:
    try:
        return path.stat().st_mtime < moment
    except OSError:
        return False  # let the read say what is wrong with it


def read_notes(
    vault: Vault, containing: Sequence[str] = (), *, changed_since: float | None = None
) -> Iterator[tuple[Path, str]]:
    """Yield every shareable, readable note with its scrubbed text.

    With ``containing``, notes that have none of those terms, neither in the
    text nor in the file name, may be left out. With ``changed_since`` (seconds
    since 1970), files last changed before then are.
    """
    paths = list(shareable_notes(vault))
    _CACHE.keep_only(vault.root, set(paths))
    for path in paths:
        if changed_since is not None and _unchanged_since(path, changed_since):
            continue
        named = any(term in name_key(path.stem) for term in containing)
        text = _read_scrubbed(path, vault.redact_terms, () if named else containing)
        if text is not None:
            yield path, text


def _find_note(vault: Vault, asked: str) -> Path | None:
    """The one shareable note ``asked`` names, or None.

    Tried in turn: the whole path, the same with ``.md`` added, then the end of
    a path, which is how a ``[[wikilink]]`` names a note. Only shareable notes
    are compared by name, so a withheld one is never hinted at, not even by
    "more than one".
    """
    asked = asked.strip()
    if link := _WIKILINK.fullmatch(asked):
        asked = link[1].strip()
    for given in (asked, f"{asked}.md"):
        path = vault.locate(given)
        if path is not None and path.suffix.lower() == ".md" and not _is_withheld(vault, path):
            return path
    wanted = name_key(asked).removesuffix(".md")
    if not wanted:
        return None
    found = [
        path
        for path in shareable_notes(vault)
        if f"/{name_key(path.relative_to(vault.root).with_suffix('').as_posix())}".endswith(
            f"/{wanted}"
        )
    ]
    if len(found) > 1:
        shown = [path.relative_to(vault.root).as_posix() for path in found]
        more = ", ..." if len(shown) > _MAX_NAMESAKES_SHOWN else ""
        raise NoteNotFoundError(
            f"{len(shown)} notes have that name: {', '.join(shown[:_MAX_NAMESAKES_SHOWN])}{more}. "
            "Give the whole path of the one you mean."
        )
    return found[0] if found else None


def read_note(vault: Vault, note_path: str) -> tuple[Path, str]:
    """Find one note by its path or name and return it with its scrubbed text.

    Every refusal gives the same error, so it can't be used to find out what
    exists outside the vault, in a hidden folder or under a withheld name.
    """
    path = _find_note(vault, note_path)
    if path is not None:
        text = _read_scrubbed(path, vault.redact_terms)
        if text is not None:
            return path, text
    raise NoteNotFoundError(
        f"No markdown note at: {scrub(note_path, vault.redact_terms).scrubbed_text} "
        "(it is missing, hidden, excluded, withheld or unreadable, or it escapes the vault). "
        "Give the whole path from the vault root, as weft_search returns it."
    )


def page(text: str, offset: int = 0, size: int = PAGE_CHARS) -> tuple[str, int | None]:
    """The part of ``text`` that starts at ``offset``, and where the next one starts.

    Ends at a line break when there is one in the second half of the page. The
    text must be scrubbed already: cutting first could split a secret so that
    neither half is recognised.
    """
    if offset and offset >= len(text):
        raise ValueError(f"offset is past the end: the note has {len(text)} characters")
    end = offset + size
    if end >= len(text):
        return text[offset:], None
    end = text.rfind("\n", offset + size // 2, end) + 1 or end
    return text[offset:end], end


def read_for_audit(path: Path) -> tuple[str, str]:
    """The raw and the scrubbed file, to work out where the matches are.

    The one function that hands raw text on. It is for ``weft.audit`` only,
    which reports line numbers to the owner's terminal and is not an MCP tool.
    The owner's own terms are not looked for: in their own notes a company name
    is no finding, and it would bury the passwords.
    """
    raw = normalise(_read_raw(path)[0])
    return raw, scrub(raw, ()).scrubbed_text


def read_conventions(vault: Vault) -> str | None:
    """The vault's ``AGENTS.md``, scrubbed, or None when it can't be read."""
    path = vault.conventions_path
    return _read_scrubbed(path, vault.redact_terms) if path else None
