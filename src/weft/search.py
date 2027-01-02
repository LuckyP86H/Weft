"""Full-text search over the vault's notes, ranked by term frequency.

Pure Python over ``Vault``: no MCP, no index, no network. Every call goes
through all the notes; ``reading`` keeps the scrubbed text of unchanged ones in
memory, so only the first search after a start or an edit pays for scrubbing.

Ranking is deliberately simple and deterministic: a note's score is how many
times the query terms appear in it (case-insensitive), plus ``NAME_WEIGHT`` for
each term in its file name, ties broken by path. The file name is the title
Obsidian shows, so a note called "Redis eviction" is about Redis even when its
text never says so.
Deciding which hits matter is the agent's job.

Only scrubbed text is searched, scored and quoted, never the raw note. If a
redacted secret could still be matched, trying ``hun``, ``hunt``, ``hunte`` and
watching for a hit would spell it out. The markers left in its place don't
match either, so looking for ``credential`` finds notes about credentials, not
every note that had one removed.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from weft.reading import REDACTION_MARKER, body_start, fold, name_key, read_notes
from weft.vault import Vault

DEFAULT_LIMIT = 10
SNIPPET_MAX_CHARS = 240
# What a term in the file name is worth, in mentions in the text.
NAME_WEIGHT = 10
# How much of a very long line to keep in front of the match.
_LEAD_CHARS = 60


@dataclass(frozen=True)
class SearchHit:
    """One matching note: where it is, a peek at the match, and its score."""

    path: str
    snippet: str
    score: int


def query_terms(query: str) -> list[str]:
    """Split a query into unique lowercase terms, keeping their order."""
    return list(dict.fromkeys(fold(unicodedata.normalize("NFC", query)).split()))


def _matchable(scrubbed: str) -> str:
    """The text terms are matched against: folded, with markers blanked out.

    Same length as ``scrubbed``, so a position in one is a position in the
    other. Terms hold no whitespace, so none can match a blank or reach across.
    """
    return fold(REDACTION_MARKER.sub(lambda marker: " " * len(marker.group()), scrubbed))


def score_text(scrubbed: str, terms: list[str]) -> int:
    """Count how often ``terms`` occur in the text (case-insensitive, substring)."""
    matchable = _matchable(scrubbed)
    return sum(matchable.count(term) for term in terms)


def score_name(stem: str, terms: list[str]) -> int:
    """``NAME_WEIGHT`` for each term the file name (without ``.md``) holds."""
    name = name_key(REDACTION_MARKER.sub(" ", stem))
    return NAME_WEIGHT * sum(term in name for term in terms)


def _first_match(matchable: str, terms: list[str], start: int) -> tuple[int, int] | None:
    """Start and end of the earliest match of any term from ``start`` on."""
    found = [(i, i + len(t)) for t in terms if (i := matchable.find(t, start)) >= 0]
    return min(found, default=None)


def snippet_for(scrubbed: str, terms: list[str]) -> str:
    """Return ~2 lines around the earliest match, in the body if there is one.

    The line holding the match plus the line after it, whitespace trimmed and
    capped at ``SNIPPET_MAX_CHARS`` so one huge line can't flood the agent's
    context. When the match is too far along its line to fit, the snippet
    starts shortly before the match instead. With no match in the text, because
    only the file name matched, it is the first lines of the body.
    """
    matchable = _matchable(scrubbed)
    match = _first_match(matchable, terms, body_start(scrubbed)) or _first_match(
        matchable, terms, 0
    )
    if match is None:
        start = body_start(scrubbed)
        if not scrubbed[start:].strip():
            return ""
        end = start
    else:
        start, end = match
    # Lines end at "\n" only. splitlines() also splits at characters such as
    # U+2028, which would count lines differently from the text it cuts.
    begin = start if match is None else scrubbed.rfind("\n", 0, start) + 1
    while scrubbed[begin].isspace():
        begin += 1  # indentation; stops at the match at the latest
    lead = ""
    if end - begin >= SNIPPET_MAX_CHARS and start - begin > _LEAD_CHARS:
        begin, lead = start - _LEAD_CHARS, "…"
    window = [line.strip() for line in scrubbed[begin:].split("\n", 2)[:2]]
    snippet = lead + "\n".join(line for line in window if line)
    if len(snippet) > SNIPPET_MAX_CHARS:
        snippet = snippet[: SNIPPET_MAX_CHARS - 1].rstrip() + "…"
    return snippet


def search(vault: Vault, query: str, limit: int = DEFAULT_LIMIT) -> list[SearchHit]:
    """Find notes with any query term in the text or file name, best matches first.

    Returns at most ``limit`` hits with vault-relative POSIX paths. A blank
    query returns nothing rather than every note.
    """
    terms = query_terms(query)
    if not terms or limit < 1:
        return []
    scored = []
    for path, text in read_notes(vault, containing=terms):
        if score := score_text(text, terms) + score_name(path.stem, terms):
            scored.append((-score, path.relative_to(vault.root).as_posix(), text))
    scored.sort()
    return [
        SearchHit(path=shown, snippet=snippet_for(text, terms), score=-negative)
        for negative, shown, text in scored[:limit]
    ]
