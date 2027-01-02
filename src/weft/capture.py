"""Capture: scrub text and file it as a note in the vault inbox.

Plain Python with no ``mcp`` import. The clock is passed in, so tests can pin
the filename and ``created`` timestamp.

Everything that ends up on disk is scrubbed, not just the body: the filename
slug, the title, the source and the vault fields (type, domain, hub, summary,
tags)
are derived from scrubbed text too. A slug built from raw text would leak
exactly what the body hides.

The vault fields follow the vault's own conventions (an AGENTS.md, say), so a
note filed by Weft looks like one the user's other tools made. Choosing their
values is judgment, so the agent supplies them; the server only scrubs,
validates and writes.
"""

from __future__ import annotations

import json
import re
import secrets
import unicodedata
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import get_args

from weft.reading import scrub_path, shareable_notes
from weft.scrub import Redaction, scrub
from weft.types import SourceType
from weft.vault import Vault, VaultError

INBOX_DIR = "inbox"
SOURCE_TYPES: tuple[str, ...] = get_args(SourceType)
_SLUG_WORDS = 5
_SLUG_CJK_CHARS = 10
_TITLE_MAX = 80
_SUMMARY_MAX = 160
_CJK_RE = re.compile(r"[\u3040-\u309f\u30a0-\u30ff\u4e00-\u9fff]")
# What json.dumps leaves as is but YAML forbids or treats as a line break or a
# byte order mark: DEL, C1 controls (NEL included), U+2028/2029, U+FEFF, U+FFFE/FFFF.
_YAML_ESCAPE_RE = re.compile(r"[\x7f-\x9f\u2028\u2029\ufeff\ufffe\uffff]")


@dataclass(frozen=True)
class CaptureResult:
    """Where the note was filed and what was redacted on the way in."""

    note_path: str
    redactions: tuple[Redaction, ...]


@dataclass(frozen=True)
class NoteMeta:
    """Optional vault-convention fields, chosen by the agent.

    ``hub`` must name an existing note (with or without ``[[ ]]``); it is
    written as a wikilink. ``tags`` may carry a leading ``#`` and cannot
    contain spaces, as in Obsidian.
    """

    note_type: str | None = None
    summary: str | None = None
    domain: str | None = None
    hub: str | None = None
    tags: tuple[str, ...] = ()


def slugify(text: str, max_words: int = _SLUG_WORDS) -> str:
    """Hyphenated slug: up to ``_SLUG_CJK_CHARS`` CJK chars kept as-is, then
    up to ``max_words`` ASCII-folded lowercase words.

    Pure-English input behaves exactly as before; CJK input (which has no
    spaces to split into words) now contributes readable characters instead
    of collapsing to ``"note"``.
    """
    # Accents are dropped (é -> e); any other non-ASCII character becomes a
    # space, so "agent。Ping" splits into two words instead of "agentping".
    folded = "".join(
        "" if unicodedata.combining(ch) else ch if ch.isascii() else " "
        for ch in unicodedata.normalize("NFKD", text)
    )
    words = re.findall(r"[a-z0-9]+", folded.lower())
    cjk = "".join(_CJK_RE.findall(text))[:_SLUG_CJK_CHARS]
    parts = [cjk] if cjk else []
    parts.extend(words[:max_words])
    return "-".join(parts) or "note"


def _one_line(text: str, max_len: int = _TITLE_MAX) -> str:
    """The first non-empty line, whitespace collapsed and capped."""
    for line in text.splitlines():
        line = " ".join(line.split())
        if line:
            return line[:max_len]
    return ""


def _hub_link(vault: Vault, hub: str) -> str:
    """``[[Hub]]`` for an existing note named ``hub``; anything else is refused.

    The name is looked up as given, then written as given: a link with a
    redacted name would point nowhere. So a name the scrubber would change is
    refused. Errors never repeat the name: it may be a secret with no telltale shape.
    """
    name = hub.strip().removeprefix("[[").removesuffix("]]")
    name = name.split("|", 1)[0].split("#", 1)[0].strip()
    if scrub(name, vault.redact_terms).scrubbed_text != name:
        raise ValueError(
            "hub looks like it contains a secret, an email address or a phone number, "
            "so it can't be written to a note. Leave hub out or rename that note."
        )
    if name not in {path.stem for path in shareable_notes(vault)}:
        raise ValueError(
            "hub must name an existing note: its exact file name, same case, "
            "without the folder or .md"
        )
    return f"[[{name}]]"


def _clean_tags(tags: list[str]) -> tuple[str, ...]:
    """Obsidian tags: leading ``#`` dropped, empties skipped, no spaces, no repeats."""
    cleaned: dict[str, None] = {}
    for tag in tags:
        tag = tag.strip().removeprefix("#")
        if not tag:
            continue
        if any(ch.isspace() for ch in tag):
            raise ValueError("tags cannot contain spaces")
        cleaned[tag] = None
    return tuple(cleaned)


def _yaml_str(value: str) -> str:
    """A double-quoted YAML scalar: a JSON string, plus the escapes only YAML needs."""
    quoted = json.dumps(value, ensure_ascii=False)
    return _YAML_ESCAPE_RE.sub(lambda match: f"\\u{ord(match[0]):04x}", quoted)


def render_note(  # pylint: disable=too-many-arguments
    body: str,
    *,
    title: str,
    created: datetime,
    source_type: str,
    source: str | None,
    redactions: tuple[Redaction, ...],
    meta: NoteMeta | None = None,
) -> str:
    """Render a note: YAML frontmatter followed by the scrubbed body.

    ``meta`` must already be scrubbed and validated; empty fields are left out.
    Raises ``ValueError`` if the note could not be saved as UTF-8, so a dry run
    fails the same way a real capture would.
    """
    meta = meta or NoteMeta()
    lines = [
        "---",
        f"title: {_yaml_str(title)}",
        f"created: {created.isoformat(timespec='seconds')}",
        f"source_type: {source_type}",
    ]
    if source:
        lines.append(f"source: {_yaml_str(source)}")
    for key, value in (
        ("type", meta.note_type),
        ("domain", meta.domain),
        ("hub", meta.hub),
        ("summary", meta.summary),
    ):
        if value:
            lines.append(f"{key}: {_yaml_str(value)}")
    if meta.tags:
        lines.append("tags:")
        lines += [f"  - {_yaml_str(tag)}" for tag in meta.tags]
    else:
        lines.append("tags: []")
    lines.append("scrubbed: true")
    if redactions:
        lines.append("redactions:")
        lines += [f'  - {{ category: "{r.category}", count: {r.count} }}' for r in redactions]
    else:
        lines.append("redactions: []")
    lines += ["---", "", body.rstrip("\n"), ""]
    note = "\n".join(lines)
    try:
        note.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(
            "the note has a broken character (half of a surrogate pair, often a "
            "cut-off emoji) that cannot be saved; remove it and try again"
        ) from None
    return note


def inbox_problem(vault: Vault, inbox_dir: str) -> str | None:
    """Why captures must not go to ``inbox_dir``, or None when they may.

    Every capture returns its path, and search leaves out notes whose path the
    scrubber would change. So an inbox named after a redacted term would give
    the term away and lose the note.
    """
    if scrub_path(inbox_dir, vault.redact_terms) != inbox_dir:
        return (
            "its name holds something Weft redacts (one of your redact_terms, an email "
            "address, a number), so search would leave out every note in it"
        )
    try:
        vault.peek_unique(inbox_dir, "note.md")
    except VaultError as exc:
        return str(exc)
    return None


def capture(  # pylint: disable=too-many-arguments,too-many-locals
    vault: Vault,
    text: str,
    source_type: SourceType,
    *,
    now: datetime,
    inbox_dir: str = INBOX_DIR,
    source: str | None = None,
    title_hint: str | None = None,
    meta: NoteMeta | None = None,
    dry_run: bool = False,
) -> CaptureResult:
    """Scrub ``text`` and write it to ``<vault>/<inbox_dir>/`` as a new note.

    Never overwrites: on a filename collision the vault appends ``-2``, ``-3``.
    With ``dry_run=True`` nothing is written; the returned ``note_path`` is
    the filename that *would* have been used. ``meta`` fields are scrubbed and
    validated like everything else, so a bad hub fails a dry run too.
    """
    if not text.strip():
        raise ValueError("text must not be empty")
    if source_type not in SOURCE_TYPES:
        raise ValueError(f"source_type must be one of {', '.join(SOURCE_TYPES)}")

    counts: Counter[str] = Counter()

    def clean(raw: str) -> str:
        result = scrub(raw, vault.redact_terms)
        for r in result.redactions:
            counts[r.category] += r.count
        return result.scrubbed_text

    body = clean(text)
    title = _one_line(clean(title_hint)) if title_hint else ""
    title = title or _one_line(body)
    clean_source = clean(source) if source else None
    meta = meta or NoteMeta()
    clean_meta = NoteMeta(
        note_type=_one_line(clean(meta.note_type)) if meta.note_type else None,
        summary=_one_line(clean(meta.summary), _SUMMARY_MAX) if meta.summary else None,
        domain=_one_line(clean(meta.domain)) if meta.domain else None,
        hub=_hub_link(vault, meta.hub) if meta.hub else None,
        tags=_clean_tags([clean(tag) for tag in meta.tags]),
    )

    redactions = tuple(Redaction(category, n) for category, n in counts.items())
    slug = slugify(title or body)
    filename = f"{now:%Y-%m-%d-%H%M}-{slug}.md"
    if scrub_path(filename, vault.redact_terms) != filename:
        # The slug joins words with hyphens, so "400, 800, 1600" can come out shaped
        # like a phone number. Search would then withhold the note Weft just wrote.
        # Keep the words and drop the number-shaped parts before giving up on
        # a readable name altogether.
        words = [word for word in slug.split("-") if not word.isdigit()]
        filename = f"{now:%Y-%m-%d-%H%M}-{'-'.join(words) or 'note'}.md"
        if scrub_path(filename, vault.redact_terms) != filename:
            # Even the fallback can hold a term ("2027", "note"): keep trying
            # names until one is clean, so the returned path never gives it away.
            for stem in (f"{now:%Y-%m-%d-%H%M}-note", "note", "capture", "untitled"):
                if scrub_path(f"{stem}.md", vault.redact_terms) == f"{stem}.md":
                    filename = f"{stem}.md"
                    break
            else:
                filename = f"{secrets.token_hex(6)}.md"
                while scrub_path(filename, vault.redact_terms) != filename:
                    filename = f"{secrets.token_hex(6)}.md"
    content = render_note(
        body,
        title=title,
        created=now,
        source_type=source_type,
        source=clean_source,
        redactions=redactions,
        meta=clean_meta,
    )
    if dry_run:
        path = vault.peek_unique(inbox_dir, filename)
    else:
        path = vault.create_unique(inbox_dir, filename, content)
    return CaptureResult(
        note_path=path.relative_to(vault.root).as_posix(),
        redactions=redactions,
    )
