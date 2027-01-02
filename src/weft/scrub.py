"""Layer 2 privacy: deterministic redaction of text before it is stored.

Pure functions only: no file I/O and no ``mcp`` import, so every rule is
testable with a plain string. Markers are visible on purpose (``[REDACTED:email]``)
so a reader can see that something was removed.

The report carries counts by category, never the matched text. Writing the
matched text into a report would make the report itself the leak.
"""

from __future__ import annotations

import base64
import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import lru_cache

from weft.scrub_labels import (
    key_value_spans,
    looks_generated,
    redact_below_labels,
    redact_tables,
    replace_spans,
    sentence_spans,
)
from weft.scrub_numbers import NARROW, id_number_spans, phone_spans

# Boundaries are ASCII on purpose. Python's default \b and \w count Chinese
# characters as word characters, so a key, address or number written directly
# against Chinese text ("密钥sk-...", "电话138...") had no boundary and passed.
_START = r"(?a:\b)"
_END = r"(?a:\b)"
# Characters that show nothing: a zero-width space inside "password:" or a token
# hides it from every rule. Joiners are kept between other scripts and emoji,
# where they do change what is shown. So are variation selectors, except after a
# letter: they make the difference between ❤️ and ❤, and hold 1️⃣ together.
_CJK = "\u3000-\u9fff\uff00-\uffef"
_INVISIBLE = re.compile(
    rf"[\u200b\u2060-\u2064\ufeff\u00ad\u180e\u034f\u061c\u200e\u200f"
    rf"\u202a-\u202e\u2066-\u2069]|(?<=[A-Za-z\u3400-\u9fff])[\ufe00-\ufe0f]+"
    rf"|(?<=[!-~{_CJK}])[\u200c\u200d]+"
    rf"|(?<![\u200c\u200d])[\u200c\u200d]++(?=[!-~{_CJK}])"
)


# Full-width letters are the same letters to a reader, so "ｐａｓｓｗｏｒｄ：x"
# and "ｓｋ-..." must not walk past rules written for ASCII. Only letters and
# the few signs a label or token is built from are folded; full-width digits
# and Chinese punctuation keep their shape (phone numbers already fold digits
# in their own copy, in scrub_numbers).
_FULLWIDTH = str.maketrans(
    {chr(0xFF21 + i): chr(0x41 + i) for i in range(26)}
    | {chr(0xFF41 + i): chr(0x61 + i) for i in range(26)}
    | {"＠": "@", "－": "-", "＿": "_"}
)


def normalise(text: str) -> str:
    """One kind of line ending, no invisible characters, ASCII letters."""
    folded = text.translate(_FULLWIDTH)
    return _INVISIBLE.sub("", folded.replace("\r\n", "\n").replace("\r", "\n"))


_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
    r"(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\Z)"
)

# --- "scheme://user:password@host" ----------------------------------------
# A port is a number, so "host:8080/a@b" is a host and a path, while "user:p/w@h"
# can only be a password with a raw slash. The password runs to the last "@"
# before the host, because an unescaped "@" may be part of it. It never crosses
# another "://", which also keeps matching linear.
_URL_LOGIN = re.compile(
    r"""(?<=[A-Za-z0-9]://)(?<!file://)(?!git@)
    [^\s:/?#\[\]]*:
    (?!(?:\d{1,5}|\$?\{\w+\}|(?i:port))[^A-Za-z0-9@:%!$&*+=._~-])
    (?P<password>[^\s@:]*+(?::(?!//)[^\s@:]*+)*+(?:@[^\s/?#@]*(?=@))*)(?=@)""",
    re.VERBOSE,
)
# "${DB_PASS}", "<password>", "{password}" and "***" are templates, not secrets.
_URL_PLACEHOLDER = re.compile(
    r"\$\{\w+\}|\$[A-Z_]+|<[A-Za-z][A-Za-z_-]*>|\{\{?[A-Za-z_.]+\}?\}|%s"
    r"|[*•.…]{3,}|[xX]{3,}"
)

# --- Secrets named by where they stand --------------------------------------
# A header, a command-line flag or a Wi-Fi QR code says what the value is, so
# the value needs no telltale shape of its own. Each pattern names the value
# in a group called "value"; only that span is replaced, so the header, the
# flag and the user name stay readable. Every repeat that could be retried from
# many starting points has an upper limit, to keep matching linear.
#
# A flag or header name also turns up in prose ("use --token to log in"), so a
# plain word after it is kept, as it is in "my password is sunflower".
_NOT_PROSE = r"(?!(?:[A-Za-z]?[a-z]*|[^\x00-\x7f]+)[.,;:!?)]*(?:\s|$))"
_CONTEXT_VALUES = (
    # "Authorization: Token x" and "ApiKey x" sit beside Bearer and Basic.
    re.compile(
        r"(?i:(?:proxy-)?authorization[\"']?\s{0,3}[:=]\s{0,3}[\"']?"
        rf"(?:token|api[-_]?key)\s+){_NOT_PROSE}(?P<value>[A-Za-z0-9._~+/=-]{{4,}})"
    ),
    # Digest auth: the response is a hash of the password, so it goes; the
    # user name and realm beside it are not secret and stay.
    re.compile(
        r"(?i:authorization[\"']?\s{0,3}[:=]\s{0,3}digest\b[^\n]{0,300}?"
        r"response\s*=\s*\")(?P<value>[0-9a-f]{16,})"
    ),
    # "--password x", "--token=x": the flag is the label. A value that is
    # itself a flag means the flag was given no value, so it is left alone.
    re.compile(
        r"(?<![\w-])--(?:password|passwd|passphrase|token|api[-_]?key|secret)"
        rf"(?:[ \t]+{_NOT_PROSE}|=)(?P<value>\"[^\"\n]+\"|'[^'\n]+'|(?!--)[^\s]+)"
    ),
    # "curl -u user:pw" (the password half only) and "sshpass -p pw".
    re.compile(
        r"(?i:\b(?:curl|wget)\b[^\n]{0,200}?(?:\s-u|\s--user)(?:[ \t]+|=)"
        r"[^\s:'\"]+:)(?P<value>[^\s'\"]+)"
    ),
    re.compile(r"\bsshpass\b[^\n]{0,80}?\s-p[ \t]?(?P<value>[^\s'\"]+)"),
    # A Wi-Fi QR code: "WIFI:T:WPA;S:Home;P:pw;;".
    re.compile(r"\bWIFI:(?:[^;\n]{0,80};){0,8}?P:(?P<value>(?:\\.|[^;\\\n])+)"),
    # A .netrc line: "machine host login user password pw".
    re.compile(r"\bmachine[ \t]+\S+[ \t]+login[ \t]+\S+[ \t]+password[ \t]+(?P<value>\S+)"),
)
# Only session-like cookies are credentials. "Cookie: theme=dark" is a
# preference, and redacting it would teach the reader to ignore markers.
_COOKIE_HEADER = re.compile(r"(?im)^[ \t]*(?:set-)?cookie[ \t]*:[ \t]*(?P<rest>[^\n]*)")
_COOKIE_PAIR = re.compile(
    r"(?i)(?:^|;[ \t]*)(?P<name>[A-Za-z0-9_.-]{0,60}(?:session|token|auth|jwt|remember)"
    r"[A-Za-z0-9_.-]{0,60}|(?:[A-Za-z0-9_-]{1,60}\.)?sid|phpsessid|jsessionid)"
    r"=(?P<value>[^;\s]{4,})"
)


def _context_spans(text: str) -> list[tuple[int, int]]:
    """Spans of values whose surroundings name them as secrets."""
    spans = []
    for pattern in _CONTEXT_VALUES:
        for match in pattern.finditer(text):
            value = match["value"].strip("\"'")
            if not _URL_PLACEHOLDER.fullmatch(value):
                spans.append(match.span("value"))
    for header in _COOKIE_HEADER.finditer(text):
        for pair in _COOKIE_PAIR.finditer(header["rest"]):
            if not _URL_PLACEHOLDER.fullmatch(pair["value"]):
                start = header.start("rest") + pair.start("value")
                spans.append((start, start + len(pair["value"])))
    kept: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if not kept or start >= kept[-1][1]:
            kept.append((start, end))
    return kept


# --- Token formats that are recognisable without a key ---------------------
# Most minimum lengths sit a little under the published length, so that a key
# that lost its last characters when it was copied is still removed.
_TOKEN = re.compile(
    rf"{_START}sk-[A-Za-z0-9_-]{{8,}}"
    rf"|{_START}github_pat_[A-Za-z0-9_]{{20,}}"
    rf"|{_START}gh[pousr]_[A-Za-z0-9]{{20,}}"
    # GitLab: 20 characters, or 27+ with ".xx.yyyyyyy" for the newer routable tokens.
    rf"|{_START}gl(?:pat|dt|rtr?|oas|ptt|cbt|ft|imt|soat|ffct|agent|wt)-"
    r"[A-Za-z0-9_-]{20,}(?:\.[0-9a-z]{2,9}){0,2}"
    # Slack: tokens, app-level tokens (xapp-1-A...-123-hex) and webhook URLs.
    rf"|{_START}xox[a-z]-[A-Za-z0-9%-]{{10,}}"
    rf"|{_START}xapp-\d-[A-Za-z0-9-]{{10,}}"
    rf"|{_START}hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/-]{{16,}}"
    # AWS access key ids: AKIA is long-lived, ASIA temporary.
    rf"|{_START}A[KS]IA[0-9A-Z]{{16}}{_END}"
    # Google: API key (35 after the prefix), client secret (28), access and refresh tokens.
    rf"|{_START}AIza[A-Za-z0-9_-]{{30,}}"
    rf"|{_START}GOCSPX-[A-Za-z0-9_-]{{20,}}"
    rf"|{_START}ya29\.(?:\.?[A-Za-z0-9_-]){{20,}}"
    rf"|{_START}1//0[A-Za-z0-9_-]{{30,}}"
    # Stripe: secret and restricted keys, webhook secrets. pk_ keys are public.
    rf"|{_START}[sr]k_(?:live|test)_[A-Za-z0-9]{{10,}}"
    rf"|{_START}whsec_[A-Za-z0-9+/]{{16,}}={{0,2}}"
    # Hugging Face (34) and npm (36).
    rf"|{_START}hf_[A-Za-z0-9]{{30,}}"
    rf"|{_START}npm_[A-Za-z0-9]{{30,}}"
    # Telegram bot tokens are "<bot id>:<35 characters>"; the colon and the
    # length together are the tell, since either half alone is ordinary.
    rf"|{_START}\d{{8,10}}:[A-Za-z0-9_-]{{35}}(?![A-Za-z0-9_-])"
    # SendGrid, Linear, Supabase, Shopify and Twilio keys carry their name.
    rf"|{_START}SG\.[A-Za-z0-9_-]{{16,}}\.[A-Za-z0-9_-]{{16,}}"
    rf"|{_START}lin_api_[A-Za-z0-9]{{20,}}"
    rf"|{_START}sbp_[A-Za-z0-9]{{30,}}"
    rf"|{_START}shp(?:at|ca|pa|ss)_[0-9a-f]{{24,}}"
    rf"|{_START}SK[0-9a-f]{{32}}{_END}"
    # A Discord webhook URL is itself the credential: whoever has it can post.
    rf"|{_START}discord(?:app)?\.com/api/webhooks/\d{{17,20}}/[A-Za-z0-9_-]{{20,}}"
    # An age secret key is bech32, which has no "1", "b", "i" or "o" in it.
    rf"|{_START}AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{{58}}{_END}"
    # JWT: base64url parts, the first one a JSON object ('{"' encodes to "eyJ").
    # An encrypted token has five parts and may leave the second one empty.
    # The header has an upper limit to keep matching linear.
    r"|(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,4000}\.{1,2}[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){0,3}"
    rf"|{_START}(?i:bearer\s+)[A-Za-z0-9._~+/-]{{8,}}=*"
)
_AUTH_HEADER = re.compile(r"(?i)authorization[\"']?\s{0,3}[:=]\s{0,3}[\"']?$")
_BASIC_AUTH = re.compile(rf"{_START}(?i:basic\s+)(?P<value>[A-Za-z0-9+/_-]{{4,}}={{0,2}})")


def _in_auth_header(match: re.Match[str]) -> bool:
    """True when the match directly follows ``Authorization:``."""
    before = match.string[max(0, match.start() - 24) : match.start()]
    return _AUTH_HEADER.search(before) is not None


def _is_basic_auth(match: re.Match[str]) -> bool:
    """True when the text after "Basic" decodes to ``user:password``.

    "basic knowledge" is prose, and decoding tells the two apart. In a real
    header, a value that looks generated is enough.
    """
    if _in_auth_header(match) and looks_generated(match["value"]):
        return True
    value = match["value"].rstrip("=").replace("-", "+").replace("_", "/")
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4)).decode()
    except ValueError:  # not base64, or not text
        return False
    return ":" in decoded and decoded.isprintable()


# "sk-learn-contrib": short lowercase words. Prefixes of real keys don't count.
_SK_WORDS = re.compile(
    r"sk-learn(?:-[a-z0-9]{1,12})+-?"
    r"|sk-(?!(?:ant|proj|live|test|svcacct|admin|or)-)[a-z]{1,12}(?:-[a-z]{1,12})+-?"
)
# "bearer certificates": one plain word, or a few joined ones.
_BEARER_WORDS = re.compile(r"(?i:bearer)\s+[A-Za-z]?[a-z]{1,15}(?:[-/_][a-z]{1,15})*[./-]?")


def _is_token(match: re.Match[str]) -> bool:
    """False for package names and prose that start like a token."""
    if _BEARER_WORDS.fullmatch(match.group()):
        return _in_auth_header(match)
    return _SK_WORDS.fullmatch(match.group()) is None


_DOMAIN = r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
_NOT_AN_EMAIL = re.compile(
    r"git@[^@]+"  # git@github.com:org/repo.git
    r"|[^@]+@\d(?:\.\d)?x\.(?:png|jpe?g|gif|webp|avif|heic|svg|ico)"  # icon@2x.png
    r"|[A-Za-z]{1,2}@[A-Za-z]{1,2}\.(?!info)[a-z]{4,}"  # q@k.transpose(-2, -1)
)


def _is_email(match: re.Match[str]) -> bool:
    """False for git remotes, image names with a scale, matrix products and handles."""
    before = match.string[max(0, match.start() - 1) : match.start()]
    if before == "@":
        return False  # @gargron@mastodon.social
    if not before.strip() and match.group().endswith((".local", ".lan", ".internal")):
        return False  # ssh pi@raspberrypi.local
    return _NOT_AN_EMAIL.fullmatch(match.group()) is None


# Order matters: credentials run first so a token is never half-eaten by a
# later pattern (an email-looking fragment inside a key, for example). The last
# item decides whether a match is really sensitive.
_RULES: tuple[tuple[str, re.Pattern[str], Callable[[re.Match[str]], bool]], ...] = (
    ("credential", _TOKEN, _is_token),
    ("credential", _BASIC_AUTH, _is_basic_auth),
    (
        # The lookbehind lets a match start only at the beginning of a run of
        # address characters. That keeps long runs without an "@" linear
        # (the old pattern was quadratic) and still redacts a long name whole.
        "email",
        re.compile(
            # The group repeats so that back-to-back addresses are all taken. "%40" is
            # an "@" in a URL.
            rf"(?<![A-Za-z0-9._%+-])(?:[A-Za-z0-9._%+-]+(?:@|%40){_DOMAIN})+{_END}"
            # "张三@qq.com". The words of a sentence before it ("发给", "邮箱是") stay.
            rf"|(?:(?![是给到为在向找问发箱系])[\u4e00-\u9fff]){{1,6}}@{_DOMAIN}{_END}"
        ),
        _is_email,
    ),
)


# --- The owner's own words (``redact_terms``) ------------------------------
# What may stand between the words of a term: "Project Falcon" is also written
# project-falcon, project_falcon, ProjectFalcon and Project%20Falcon, or broken
# over two lines.
_TERM_GAP = r"(?:[\s_.+-]|%20){0,20}"
# Markers left by the rules above. A term such as "email" must not match in one.
_MARKER = r"\[REDACTED:\w+\]"


def _word_pattern(word: str) -> str:
    """``word`` as a pattern, each accented letter in either of its forms."""
    parts = []
    for char in unicodedata.normalize("NFC", word):
        decomposed = unicodedata.normalize("NFD", char)
        if decomposed == char:
            parts.append(re.escape(char))
        else:
            parts.append(f"(?:{re.escape(char)}|{re.escape(decomposed)})")
    return "".join(parts)


@lru_cache(maxsize=16)
def _term_pattern(terms: tuple[str, ...]) -> re.Pattern[str] | None:
    """One pattern for all ``terms``, longest first, or None when there are none.

    A term matches anywhere, also inside a longer word, so that "Acme" covers
    acme_prod and AcmeCorp. Only a term of up to three ASCII letters or digits
    has to stand alone: "AI" would otherwise be found in "said".
    """
    options = []
    for term in sorted({normalise(term).strip() for term in terms}, key=len, reverse=True):
        words = [word for word in re.split(r"[\s_-]+", term) if word]
        if not words:
            continue
        alone = len(term) <= 3 and term.isascii() and term.isalnum()
        # An accented letter is one character or two, depending on who typed
        # it, and one word may mix the two forms letter by letter.
        option = _TERM_GAP.join(_word_pattern(word) for word in words)
        if alone:
            # A plural still names it: "AIs" and "CEOs" go too.
            option = rf"(?<![A-Za-z0-9]){option}[sS]?(?![A-Za-z0-9])"
        options.append(option)
    if not options:
        return None
    return re.compile(rf"{_MARKER}|({'|'.join(dict.fromkeys(options))})", re.IGNORECASE)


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
    first, so a term that contains another term wins. Code that has a ``Vault``
    passes ``vault.redact_terms``.

    Text with nothing to redact is returned as it is. Otherwise the result has
    ``\\n`` line endings, no zero-width characters and ASCII letters where the
    original had full-width ones.
    """
    counts: Counter[str] = Counter()
    # Private keys go first: "private_key: -----BEGIN" would otherwise lose its
    # first word to the key/value pass and leave the rest behind.
    result, counts["credential"] = _PRIVATE_KEY.subn(
        "[REDACTED:credential]", normalise(text)
    )
    logins = [
        login.span()
        for login in _URL_LOGIN.finditer(result)
        if not _URL_PLACEHOLDER.fullmatch(login["password"])
    ]
    result, matched = replace_spans(result, logins)
    counts["credential"] += matched
    result, matched = replace_spans(result, _context_spans(result))
    counts["credential"] += matched
    for redact in (redact_tables, redact_below_labels):
        result, matched = redact(result)
        counts["credential"] += matched
    for find in (key_value_spans, sentence_spans):
        result, matched = replace_spans(result, find(result))
        counts["credential"] += matched
    for category, pattern, is_sensitive in _RULES:
        spans = [m.span() for m in pattern.finditer(result) if is_sensitive(m)]
        result, matched = replace_spans(result, spans, category)
        counts[category] += matched
    for category, find in (("id_number", id_number_spans), ("phone", phone_spans)):
        spans = find(result.translate(NARROW))
        result, counts[category] = replace_spans(result, spans, category)

    if term_pattern := _term_pattern(tuple(terms)):
        spans = [found.span() for found in term_pattern.finditer(result) if found[1]]
        result, counts["term"] = replace_spans(result, spans, "term")

    redactions = tuple(Redaction(category, n) for category, n in counts.items() if n)
    return ScrubResult(scrubbed_text=result if redactions else text, redactions=redactions)
