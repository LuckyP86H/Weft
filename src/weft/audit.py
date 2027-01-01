"""``weft audit``: which notes already in the vault hold something secret-looking?

Notes written before a scrub rule existed, or never captured through Weft, may
hold secrets. Weft does not edit existing notes, so this only points at them:
the note, the category, a count and the lines to look at. Never the text itself,
which would turn the report into the leak.

It is a command for the owner's terminal, not an MCP tool: the agent has no use
for a list of the places where secrets live. A clean report means no rule
matched, not that the vault is clean.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from weft.reading import ReadError, read_for_audit, scrub_path
from weft.vault import Vault

_MARKER = re.compile(r"\[REDACTED:(\w+)\]")
_MAX_LINES_SHOWN = 8


@dataclass(frozen=True)
class Finding:
    """One file worth a look: what was matched and where, or why it was not read."""

    path: str  # the real vault-relative path
    in_name: tuple[str, ...] = ()  # categories matched in the path itself
    lines: tuple[tuple[str, tuple[int, ...]], ...] = ()  # category -> line of each match
    not_read: str | None = None


def match_lines(raw: str, scrubbed: str) -> dict[str, list[int]]:
    """The line of every span the scrubber replaced, by category.

    The text between two markers is unchanged, so finding it again in ``raw``
    shows where the replaced span was. A very short piece may be found a little
    early, inside the span, so treat a line as "look around here".
    """
    found: dict[str, list[int]] = {}
    pos = done = line = 0
    previous_end = 0
    for marker in _MARKER.finditer(scrubbed):
        kept = scrubbed[previous_end : marker.start()]
        pos = max(raw.find(kept, pos), pos) + len(kept)
        line += raw.count("\n", done, pos)
        done = pos
        previous_end = marker.end()
        if raw.startswith(marker.group(), pos):
            pos += len(marker.group())  # redacted earlier, nothing left to find
            continue
        found.setdefault(marker[1], []).append(line + 1)
        if raw.startswith("-----BEGIN", pos):
            # A long span: step over it, or what follows is "found" inside it.
            pos = max(raw.find("-----END", pos), pos)
    return found


def audit(vault: Vault) -> Iterator[Finding]:
    """Yield a finding for every text file that matches a rule or can't be read."""
    yield from audit_report(vault)[0]


def audit_report(vault: Vault) -> tuple[list[Finding], int]:
    """Every finding, and how many text files were looked at.

    Unlike the MCP tools this includes hidden folders such as ``.trash``: a
    deleted note still syncs. It also looks past notes: a plugin's
    ``data.json``, a canvas board or a stray ``.env`` syncs too, and can
    hold a key. The count is the denominator an empty report needs: "no
    rule matched" means little without knowing how much was checked.
    """
    findings: list[Finding] = []
    checked = 0
    for path in vault.iter_all_text():
        checked += 1
        shown = path.relative_to(vault.root).as_posix()
        # Count markers, not just kinds: a name holding both a marker from an
        # earlier redaction and a real address is still a finding.
        scrubbed_counts = Counter(_MARKER.findall(scrub_path(shown, vault.redact_terms)))
        shown_counts = Counter(_MARKER.findall(shown))
        in_name = {
            category
            for category, count in scrubbed_counts.items()
            if count > shown_counts[category]
        }
        lines: dict[str, list[int]] = {}
        not_read = None
        try:
            lines = match_lines(*read_for_audit(path))
        except ReadError as exc:
            not_read = str(exc)
        if in_name or lines or not_read:
            findings.append(Finding(
                path=shown,
                in_name=tuple(sorted(in_name)),
                lines=tuple((category, tuple(at)) for category, at in sorted(lines.items())),
                not_read=not_read,
            ))
    for path, reason in vault.iter_unchecked():
        findings.append(
            Finding(path=path.relative_to(vault.root).as_posix(), not_read=reason)
        )
    return findings, checked


def describe(finding: Finding, terms: tuple[str, ...], *, show_path: bool = False) -> str:
    """One line for the terminal. The path is scrubbed unless ``show_path``."""
    path = finding.path if show_path else scrub_path(finding.path, terms)
    parts = []
    if finding.in_name:
        parts.append(f"in the file name: {', '.join(finding.in_name)}")
    for category, lines in finding.lines:
        at = ", ".join(map(str, lines[:_MAX_LINES_SHOWN]))
        more = ", ..." if len(lines) > _MAX_LINES_SHOWN else ""
        parts.append(f"{category} x {len(lines)} (line {at}{more})")
    if finding.not_read:
        parts.append(f"NOT CHECKED, {finding.not_read}")
    # A file name may hold a line break or an escape sequence; the terminal must not run it.
    safe = "".join(ch if ch.isprintable() else "?" for ch in path)
    return f"{safe}: {'; '.join(parts)}"
