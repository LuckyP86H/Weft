"""Layer 2 privacy: deterministic redaction of text before it is stored.

Pure functions only: no file I/O and no ``mcp`` import, so every rule is
testable with a plain string. Markers are visible on purpose (``[REDACTED:email]``)
so a reader can see that something was removed.

The report carries counts by category, never the matched text. Writing the
matched text into a report would make the report itself the leak.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass


def _looks_like_phone(match: re.Match[str]) -> bool:
    """Reject bare digit runs that are not phone-shaped (order numbers, ISBNs).

    A match with separators or a leading ``+`` is accepted. A bare run of
    digits must be exactly 10 digits, or 11 starting with 1.
    """
    text = match.group()
    if re.search(r"[\s.()+-]", text):
        return True
    return len(text) == 10 or (len(text) == 11 and text.startswith("1"))


# Boundaries are ASCII on purpose. Python's default \b and \w count Chinese
# characters as word characters, so a key, address or number written directly
# against Chinese text ("密钥sk-...", "电话138...") had no boundary and passed.
_START = r"(?a:\b)"
_END = r"(?a:\b)"
# A value after "password:" ends at whitespace, or at Chinese punctuation that
# is not followed by ASCII: that keeps the rest of a Chinese sentence without
# leaking the tail of a password like "Abc！23secret".
_PUNCT = "，。；：！？、（）「」“”"
_VALUE = rf"\S(?:[^\s{_PUNCT}]|[{_PUNCT}](?=[!-~]))*"

# Order matters: credentials run first so a token is never half-eaten by a
# later pattern (an email-looking fragment inside a key, for example).
# \s after password/api key is deliberate: the value may sit on the next line,
# and over-redacting one word is cheaper than leaking a secret.
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "credential",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"
            rf"|{_START}sk-[A-Za-z0-9_-]{{8,}}"
            rf"|{_START}github_pat_[A-Za-z0-9_]{{20,}}"
            rf"|{_START}gh[pousr]_[A-Za-z0-9]{{20,}}"
            rf"|{_START}xox[baprs]-[A-Za-z0-9-]{{10,}}"
            rf"|{_START}AKIA[0-9A-Z]{{16}}{_END}"
            rf"|{_START}(?i:bearer\s+)[A-Za-z0-9._~+/-]{{8,}}=*"
            rf"|{_START}(?i:password\s*[:=]\s*){_VALUE}"
            rf"|{_START}(?i:api[_-]?key\s*[:=]\s*){_VALUE}"
        ),
    ),
    (
        # The lookbehind lets a match start only at the beginning of a run of
        # address characters. That keeps long runs without an "@" linear
        # (the old pattern was quadratic) and still redacts a long name whole.
        "email",
        re.compile(
            # The group repeats so that back-to-back addresses are all taken.
            r"(?<![A-Za-z0-9._%+-])(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})+" + _END
        ),
    ),
    (
        # 10+ digits with common separators. Dates (2026-10-14) and short
        # numbers do not match.
        "phone",
        re.compile(
            r"(?<![A-Za-z0-9_.])\+?\d{1,3}?[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{4}"
            r"(?![A-Za-z0-9_])"
        ),
    ),
)


@dataclass(frozen=True)
class Redaction:
    """How many matches one category removed."""

    category: str
    count: int


@dataclass(frozen=True)
class ScrubResult:
    """Scrubbed text plus a counts-only report."""

    scrubbed_text: str
    redactions: tuple[Redaction, ...]


def scrub(text: str, terms: Iterable[str] = ()) -> ScrubResult:
    """Replace sensitive spans in ``text`` with markers and count each category.

    ``terms`` are literal strings from the user's ``redact_terms`` setting
    (company names, codenames). They are matched case-insensitively, longest
    first, so a term that contains another term wins.
    """
    counts: Counter[str] = Counter()
    result = text

    for category, pattern in _RULES:
        matched = 0

        def replace(match: re.Match[str], category: str = category) -> str:
            nonlocal matched
            if category == "phone" and not _looks_like_phone(match):
                return match.group()
            matched += 1
            return f"[REDACTED:{category}]"

        result = pattern.sub(replace, result)
        if matched:
            counts[category] += matched

    literal_terms = sorted({t for t in terms if t}, key=len, reverse=True)
    if literal_terms:
        term_pattern = re.compile("|".join(re.escape(t) for t in literal_terms), re.IGNORECASE)
        result, n = term_pattern.subn("[REDACTED:term]", result)
        if n:
            counts["term"] += n

    return ScrubResult(
        scrubbed_text=result,
        redactions=tuple(Redaction(category, n) for category, n in counts.items()),
    )
