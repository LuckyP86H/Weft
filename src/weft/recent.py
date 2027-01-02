"""What came into the vault lately, and how many of those notes Weft captured.

A note's date is the ``created`` field in its frontmatter, which every capture
has and which survives a copy to another machine. Without one it is the time
the file last changed.

Plain Python over ``reading``, so every field comes from scrubbed text.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from weft.reading import body_start, read_notes
from weft.scrub import scrub
from weft.vault import Vault

DEFAULT_DAYS = 7
DEFAULT_LIMIT = 20
_FIELD = re.compile(r"^([A-Za-z_]+):[ \t]*(\S.*?)[ \t\r]*$", re.MULTILINE)
_CHINESE = re.compile(r"[\u4e00-\u9fff]")


@dataclass(frozen=True)
class RecentNote:
    """One note and its date. ``dated_by`` says where the date is from."""

    path: str
    title: str
    date: str
    dated_by: str  # "created" or "modified"
    source_type: str | None = None


@dataclass(frozen=True)
class CaptureCounts:
    """The captures in the vault, counted the way the dogfood guide counts them."""

    notes: int
    days: int
    in_chinese: int


def frontmatter_fields(text: str, terms: tuple[str, ...] = ()) -> dict[str, str]:
    """The one-line ``key: value`` fields at the top of a note, unquoted.

    Not a YAML parser: lists and nested values are left out, and that is all
    the two functions below need. Unquoting can undo an escape the scrubber
    could not see through (``"\\u0046alcon"``), so every value is scrubbed
    again after it is decoded.
    """
    fields = {}
    for key, value in _FIELD.findall(text[: body_start(text)]):
        if value[0] == '"':
            try:
                value = str(json.loads(value))
            except ValueError:
                value = value.strip('"')
        value = value.strip("'") if value[0:1] == "'" else value
        fields[key] = scrub(value, terms).scrubbed_text
    return fields


def _created(fields: dict[str, str]) -> datetime | None:
    """The ``created`` field as a time with a zone, or None when it isn't one."""
    try:
        return datetime.fromisoformat(fields["created"]).astimezone()
    except (KeyError, ValueError, OverflowError, OSError):
        return None


def recent_notes(
    vault: Vault, *, now: datetime, days: int = DEFAULT_DAYS, limit: int = DEFAULT_LIMIT
) -> list[RecentNote]:
    """Notes dated within the last ``days`` days, newest first.

    A ``created`` field can be newer than the file's preserved modification
    time, so the file time alone cannot rule a note out. But such a note names
    a month of the period somewhere, and looking for that is far quicker than
    scrubbing every old note. A date more than a day in the future is a typo or
    a skewed clock, not a recent note.
    """
    since = now - timedelta(days=days)
    dated: list[tuple[datetime, str, RecentNote]] = []
    notes = dict(read_notes(vault, containing=_months(since, now)))
    notes |= {
        path: text
        for path, text in read_notes(vault, changed_since=since.timestamp())
        if path not in notes
    }
    for path, text in notes.items():
        fields = frontmatter_fields(text, vault.redact_terms)
        created = _created(fields)
        when = created or _modified(path)
        if when is None or when < since or when > now + timedelta(days=1):
            continue
        shown = path.relative_to(vault.root).as_posix()
        note = RecentNote(
            path=shown,
            title=fields.get("title") or path.stem,
            date=when.isoformat(timespec="seconds"),
            dated_by="created" if created else "modified",
            source_type=fields.get("source_type"),
        )
        dated.append((when, shown, note))
    dated.sort(key=lambda item: item[1])
    dated.sort(key=lambda item: item[0], reverse=True)
    return [note for _, _, note in dated[:limit]]


def _months(since: datetime, now: datetime) -> list[str]:
    """How the months from ``since`` to ``now`` start an ISO date, in every form
    ``datetime.fromisoformat`` reads. A day is added at each end for time zones."""
    day, last = since - timedelta(days=1), now + timedelta(days=1)
    found: dict[str, None] = {}
    while day <= last:
        week_year = day.isocalendar().year
        for start in (f"{day:%Y-%m}", f"{day:%Y%m}", f"{week_year}-w", f"{week_year}w"):
            found[start] = None
        day += timedelta(days=1)
    return list(found)


def _modified(path: Path) -> datetime | None:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime).astimezone()
    except (OSError, OverflowError, ValueError):
        return None


def _captures(vault: Vault) -> Iterator[tuple[datetime, str]]:
    """When each captured note was made, and its body."""
    for _, text in read_notes(vault, containing=("source_type:",)):
        fields = frontmatter_fields(text, vault.redact_terms)
        created = _created(fields)
        if created and fields.get("scrubbed") == "true" and "source_type" in fields:
            yield created, text[body_start(text) :]


def count_captures(vault: Vault) -> CaptureCounts:
    """How many notes Weft captured, on how many days, and how many hold Chinese."""
    captures = list(_captures(vault))
    return CaptureCounts(
        notes=len(captures),
        days=len({created.date() for created, _ in captures}),
        in_chinese=sum(bool(_CHINESE.search(body)) for _, body in captures),
    )
