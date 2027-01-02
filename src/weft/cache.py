"""Scrubbed notes, kept in memory so that a note is scrubbed once per version.

Scrubbing is nearly all of what a search costs: about 5 ms for a page of text,
so 16 seconds for a word that is in 3,000 notes, on every call. The second call
can use the result of the first as long as the file has not changed.

Only scrubbed text is kept, only in this process, and never on disk: a cache
file would be one more copy of the notes to protect.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Collection
from pathlib import Path

# About 64 MB for a vault in Chinese, half that in English. Notes past the
# limit are scrubbed on every call, as all of them were before.
MAX_CHARS = 32 * 1024 * 1024
# Tiny notes cost almost no chars, so count entries too: each one is a
# path, a version and a tuple in memory.
MAX_ENTRIES = 20_000
# A file changed this recently is not kept: a second change within the clock's
# resolution (2 s on some drives) could leave its time and size the same.
SETTLE_NS = 3 * 1_000_000_000

Version = tuple[int, int, int, int, int]


def version_of(status: os.stat_result) -> Version:
    """What changes when a file does.

    Sync tools may set the modification time back to what it was elsewhere, so
    it is not enough alone; the inode and change time catch a replaced file.
    """
    return (
        status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns, status.st_ctime_ns
    )  # fmt: skip


class ScrubbedNotes:
    """Scrubbed text by path. Safe to use from several threads."""

    def __init__(self, max_chars: int = MAX_CHARS, max_entries: int = MAX_ENTRIES) -> None:
        self._max_chars = max_chars
        self._max_entries = max_entries
        self._chars = 0
        self._notes: dict[Path, tuple[Version, tuple[str, ...], str]] = {}
        self._lock = threading.Lock()

    def get(self, path: Path, terms: tuple[str, ...]) -> str | None:
        """The text kept for the file as it is on disk now, or None.

        ``terms`` are the owner's redact_terms: text scrubbed with other ones
        is not an answer.
        """
        with self._lock:
            kept = self._notes.get(path)
        if kept is None:
            return None
        try:
            # Not following links: a note swapped for one must be read again,
            # which is where links are refused.
            if (version_of(os.lstat(path)), terms) == kept[:2]:
                return kept[2]
        except OSError:
            pass  # gone, or no longer readable
        self._drop([path])
        return None

    def put(
        self, path: Path, terms: tuple[str, ...], status: os.stat_result, text: str
    ) -> None:
        """Keep ``text``, scrubbed from the file that had ``status`` when it was opened."""
        if time.time_ns() - max(status.st_mtime_ns, status.st_ctime_ns) < SETTLE_NS:
            return
        self._drop([path])
        with self._lock:
            if len(text) > self._max_chars or path in self._notes:
                return
            # Make room by forgetting the oldest quarter, not by refusing:
            # refusing would leave alphabetically late notes re-scrubbed on
            # every search forever, however often they are read.
            while self._notes and (
                self._chars + len(text) > self._max_chars
                or len(self._notes) >= self._max_entries
            ):
                for old in list(self._notes)[: max(1, len(self._notes) // 4)]:
                    self._chars -= len(self._notes.pop(old)[2])
            self._notes[path] = (version_of(status), terms, text)
            self._chars += len(text)

    def keep_only(self, root: Path, paths: Collection[Path]) -> None:
        """Forget notes under ``root`` that are not in ``paths``: deleted, moved or hidden."""
        with self._lock:
            known = list(self._notes)
        self._drop([p for p in known if p not in paths and p.is_relative_to(root)])

    def clear(self) -> None:
        """Forget everything kept."""
        with self._lock:
            self._notes.clear()
            self._chars = 0

    def _drop(self, paths: list[Path]) -> None:
        with self._lock:
            for path in paths:
                if kept := self._notes.pop(path, None):
                    self._chars -= len(kept[2])
