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
_VALUE = rf"\S(?:[^\s{_PUNCT}]|[{_PUNCT}]+(?=[!-~]))*"

# --- "key: value" secrets -------------------------------------------------
# A small pattern finds the key and separator; plain code then decides, from
# the words in the key and the shape of the value, whether it is a secret.

_LABELS_PASSWORD = "密码|密碼|口令"
_LABELS_TOKEN = "密钥|秘钥|私钥|令牌|金鑰"
_KEY = re.compile(
    rf"""["'`*]{{0,2}}
    (?P<key>(?<![A-Za-z0-9_.-])(?:(?i:(?:api|access|secret|private|auth)[ ]key)|[A-Za-z0-9_.-]+)
        |{_LABELS_PASSWORD}|{_LABELS_TOKEN})
    ["'`*]{{0,2}}\]?(?P<note>[ ]?[（(][^（()）\n]{{1,20}}[)）])?
    (?P<before>\s*)(?P<sep>[是为為]?[:=：＝]{{1,3}}>?|[是为為]|\|(?!\|))(?:\*\*(?=\s))?
    (?P<block>[ \t]*[|>][+-]?[ \t]*(?=\n))?(?P<after>\s*)""",
    re.VERBOSE,
)
_QUOTED = re.compile(
    r'"((?:[^"\\\n]|\\.)+)"|\'((?:[^\'\\\n]|\\.)+)\''
    r'|`([^`\n]+)`|“([^“”\n]{1,500})”'
)
# Text glued to a closing quote ('"abc"def') is still part of the value.
_GLUED = re.compile(r"(?![,;:)\]}>\"'`*.&|/])[!-~]+")
# Template placeholders may contain spaces, so they are read before bare values.
_TEMPLATE = re.compile(r"(?:<[A-Za-z][A-Za-z _-]*>|\$?\{\{[^{}\n]*\}\})(?![!-~])")
_BARE_ANY = re.compile(_VALUE)
_BARE_ASCII = re.compile(rf"[!-~]+(?:[{_PUNCT}]+[!-~]+)*")

# These keys were always redacted whatever the value looks like, even on the
# next line. Only placeholders and code are exempt.
_ALWAYS = re.compile(r"(?i)(?:^|[.-])(?:password|api[_-]?key)$")
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_PASSWORD_WORDS = ("password", "passwd", "passphrase")
_TOKEN_WORDS = {
    "secret", "secrets", "token", "apikey", "secretkey", "privatekey", "accesskey", "accesstoken",
    "authtoken", "credential", "credentials", "authorization",
}  # fmt: skip
_KEY_QUALIFIERS = {
    "api", "access", "secret", "private", "auth", "encryption", "signing", "account", "master",
}  # fmt: skip
# "token_count" or "password_policy" describe a secret; they do not hold one.
_METADATA_WORDS = {
    "count", "limit", "length", "len", "size", "type", "name", "url", "uri", "path", "file", "id",
    "expiry", "expires", "expiration", "ttl", "policy", "field", "rules", "hint", "min", "max",
    "budget", "usage", "reset", "enabled", "required", "at", "in", "rate",
}  # fmt: skip
# "pass" alone is an everyday word ("first_pass"), so it needs one of these.
_ACCOUNT_WORDS = {
    "db", "database", "smtp", "mail", "email", "user", "root", "admin", "mysql", "postgres", "pg",
    "redis", "ftp", "wifi", "login", "app",
}  # fmt: skip
_OTHER_KEYS = {"primary", "foreign", "cache", "sort", "public", "partition", "row", "index"}

_PLACEHOLDERS = {
    "required", "optional", "none", "null", "nil", "undefined", "true", "false", "changeme",
    "change-me", "todo", "tbd", "n/a", "str", "string", "int", "bool", "bytes", "any",
}  # fmt: skip
_PLACEHOLDER_SHAPE = re.compile(
    r"(?:\[REDACTED:\w+\])+|<[A-Za-z][A-Za-z _-]*>|\$\{[A-Za-z_][\w.]*\}|\$[A-Z_][A-Z0-9_]*"
    r"|\{\{[^{}]*\}\}|[*•.…]{3,}|[xX]{3,}|(?i:your[-_][a-z_-]+)"
    r"|(?:~|\.{1,2}|/(?:home|Users|etc|var|run|opt|usr|tmp))/\S*"
    r"|(?i:bcrypt|scrypt|argon2(?:id?)?|pbkdf2|md5|sha-?\d+|(?:rsa|aes)(?:-?\d+)?|ed25519|base64)"
    r"|(?i:1password|bitwarden|keepass|lastpass)"
)
_CODE_SHAPE = re.compile(
    r"(?:process\.env|os\.environ|import\.meta|self|this|config|settings|args|request)"
    r"(?:\.\w+|\[.*)+[,;)]*$"
    r"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+\("
    r"|(?:getenv|env|getpass|input|prompt)[(\[]"
    r"|(?:Optional|Union|list|dict)\["
)
# "params.token", "get_token(user)", "eos_token": code that passes a secret on.
_EXPRESSION = re.compile(r"[A-Za-z_]+(?:\.[A-Za-z_]+|[(\[][A-Za-z_.,\"'()\[\]]*)*[,;]*")
# A default or fallback written after code or a type is the real secret:
# os.getenv("X", "hunter2"), process.env.X || "hunter2", password: str = "hunter2".
_FALLBACK = re.compile(
    r"""(?:[^\n;"']|"[^"\n]*"|'[^'\n]*'){0,200}?(?:,|\|\||\?\?|\bor\b)\s*("[^"\n]+"|'[^'\n]+')"""
)
_TYPED_DEFAULT = re.compile(r"""\w+(?:\s*\|\s*\w+)?\s*=\s*("[^"\n]+"|'[^'\n]+')""")
_PRICE_OR_DATE = re.compile(r"[\d,.]{1,9}[kKmM%]?|\$\d+\.\d+|\d{4}-\d\d-\d\d\S*")
_LENGTH_RULE = re.compile(r"\d+(?:[-~]\d+)?\+?")
# Chinese after a password label is redacted, since a password may be Chinese.
# These openings are the exception: they talk about a password, they are not one.
_CHINESE_NOTE = re.compile(
    r"请(?:联系|咨询|问|找|向|参考|查看|妥善|定期|及时|尽快|勿|不要)"
    r"|(?:不要|切勿|勿|别)(?:写|存|放在|记在|发给|告诉|分享|泄露|外传|共用|重复使用)"
    r"|(?:和|与|跟|同).{1,10}(?:一样|相同|一致)$|同上"
    r"|(?:详见|参见|见|保存在|存放在|存在|放在|记在).{1,20}(?:里|中|内|上|文档|条目|备注)"
    r"|每隔?.{0,4}(?:天|周|月|年|季度)(?:更换|轮换|修改|重置|换)"
    r"|(?:长度)?(?:至少|最少|必须|需要|应该)(?:要)?(?:包含|含有?|有|为|是|定期|大于|超过)"
    r"|有效期(?:为|是)?\d|(?:已经?)?(?:忘记了|过期了|失效了|重置了|更换了)|(?:还?没有?|尚?未)设置"
)
_NEXT_ENV_LINE = re.compile(r"[A-Z_][A-Z0-9_]*=")


def _key_kind(key: str) -> str | None:
    """Classify a key as ``"password"``, ``"token"``, ``"key"`` or neither, by whole words."""
    words = [w.lower() for w in _WORDS.findall(key)]
    while words and words[-1].isdigit():
        words.pop()
    # "passwords:" holds passwords too; "tokens:" stays kept on purpose, since
    # it so often counts LLM tokens rather than holding one.
    singular = [w[:-1] if w.endswith("s") else w for w in words]
    if words and ({words[-1], singular[-1]} & _METADATA_WORDS or "per" in words):
        return None
    if (
        re.fullmatch(_LABELS_PASSWORD, key)
        or any(w.endswith(_PASSWORD_WORDS) or w == "pwd" for w in singular)
        or (words[-1:] == ["pass"] and _ACCOUNT_WORDS.intersection(words))
    ):
        return "password"
    if (
        re.fullmatch(_LABELS_TOKEN, key)
        or _TOKEN_WORDS.intersection(words)
        or any(a in _KEY_QUALIFIERS and b in ("key", "keys") for a, b in zip(words, words[1:]))
    ):
        return "token"
    if (
        len(words) > 1
        and words[-1] in ("key", "keys")
        and key.isupper()
        and words[-2] not in _OTHER_KEYS
    ):
        return "key"  # STRIPE_KEY
    return None


def _is_placeholder_or_code(value: str) -> bool:
    """True for ``required``, ``${VAR}``, ``os.getenv(...)`` and similar."""
    bare = value.rstrip(",;")
    return (
        bare.rstrip(".)]}").casefold() in _PLACEHOLDERS
        or _PLACEHOLDER_SHAPE.fullmatch(bare) is not None
        or _CODE_SHAPE.match(bare) is not None
    )


def _is_chinese_note(value: str) -> bool:
    """True for ``请联系管理员获取``, unless something in it could be the secret."""
    return _CHINESE_NOTE.match(value) is not None and all(
        re.fullmatch(r"\d{1,3}", part) or _PLACEHOLDER_SHAPE.fullmatch(part)
        for part in re.findall(r"[!-~]+", value)
    )


def _looks_generated(value: str) -> bool:
    """True for text with a digit, or with letter case jumping about (``PmtKCVHq``)."""
    if re.search(r"\d", value):
        return True
    jumps = sum(a.isalpha() and b.isalpha() and a.isupper() != b.isupper()
                for a, b in zip(value, value[1:]))  # fmt: skip
    return len(value) >= 8 and jumps / len(value) > 0.34  # camelCase stays below


def _looks_secret(kind: str, value: str, env_line: bool, quoted: bool) -> bool:
    """Decide by shape, so prose and code after a key-like word are kept."""
    if kind == "password":
        # A password may itself be Chinese ("密码：我的中文口令123"); the key
        # already named it a password, so non-ASCII is not prose evidence here.
        return len(value) >= 4
    # Chinese glued to a token must not hide it: judge the ASCII head alone too.
    if not value.isascii():
        head = re.match(r"[!-~]+", value)
        if head and _looks_secret(kind, head.group(), env_line, quoted):
            return True
        if not re.search(rf"[{_PUNCT}]", value) and not _looks_generated(value):
            return False
    core = value.rstrip(".,;:!?)]}")
    generated = _looks_generated(core)
    if kind == "key":
        return len(core) >= 8 and generated and re.search(r"[A-Za-z]", core) is not None
    # No digit: quoted text needs a symbol, bare text one that prose lacks.
    symbol = r"[^A-Za-z' ]" if quoted else r"[^A-Za-z'/_.-]"
    return (
        len(core) >= 6
        and not _PRICE_OR_DATE.fullmatch(core)
        and (generated or (env_line and len(core) >= 8) or re.search(symbol, core) is not None)
    )


def _next_secret_key(text: str, pos: int) -> int:
    """Return where the next secret key starts, or the end of the text.

    A value stops there. In ``token: password: x`` the word ``password`` is a
    key, not the token, and swallowing it would leave ``x`` in the clear.
    """
    while match := _KEY.search(text, pos):
        cell = match["sep"] != "|" or _in_table_cell(text, match.start())
        if cell and _key_kind(match["key"]):
            return match.start()
        pos = match.end()
    return len(text)


def _read_value(
    text: str, start: int, stop: int, always: bool, kind: str
) -> tuple[str, int, bool] | None:
    """Read the value at ``start``: content without quotes, its end, and if it was quoted."""
    if quoted := _QUOTED.match(text, start):
        if glued := _GLUED.match(text, quoted.end()):
            return text[start : glued.end()], glued.end(), False
        return next(g for g in quoted.groups() if g is not None), quoted.end(), True
    if always:
        bare = _BARE_ANY.match(text, start, stop)
        return (bare.group(), bare.end(), False) if bare else None
    bare = _BARE_ASCII.match(text, start, stop)
    if kind in ("password", "token"):
        # The value may be, or end in, Chinese ("密码：我的中文口令123",
        # "DB_PASSWORD=hunter中文123"): _BARE_ASCII alone reads none of the
        # first and only half of the second. _BARE_ANY still stops at Chinese
        # punctuation, so the rest of the sentence survives. An ASCII head
        # that is a placeholder keeps its Chinese tail ("密码：bcrypt加密").
        if bare is None or (
            bare.end() < stop
            and not text[bare.end()].isascii()
            and text[bare.end()] not in _PUNCT
            and not _is_placeholder_or_code(bare.group())
        ):
            bare = _BARE_ANY.match(text, start, stop) or bare
    return (bare.group(), bare.end(), False) if bare else None


def _fallback_span(text: str, start: int) -> tuple[int, int] | None:
    """Find the literal in ``os.getenv("X", "hunter2")`` or ``str = "hunter2"``."""
    match = _TYPED_DEFAULT.match(text, start) or _FALLBACK.match(text, start)
    if match is None:
        return None
    literal = match[1][1:-1]
    if _key_kind(literal) or _is_placeholder_or_code(literal) or len(literal) < 4:
        return None  # config.get("db", "password") names a key, it holds no secret
    return match.span(1)


def _in_table_cell(text: str, start: int) -> bool:
    """True when the key opens a Markdown table cell."""
    return text[max(0, start - 10) : start].rstrip(" \t").endswith("|")


def _is_prose_or_code(match: re.Match[str], kind: str, content: str, after: str) -> bool:
    """Rules, sentences and expressions that only look like ``key: secret``."""
    if _LENGTH_RULE.fullmatch(content) and (after in tuple("位个個字") or "-" in content[1:4]):
        return True  # "密码：6-20位"
    if re.fullmatch(r"(?:至少|最少|不少于|不超过)?\d+(?:[-~]\d+)?[位个個字](?:以上|以下)?", content):
        return True  # "密码：至少8位"
    if match["sep"] in "是为為|" or match["note"]:
        # "密码是bcrypt", "| password | username |", "password (optional): leave blank"
        if match["sep"] in "是为為" and kind != "password":
            return True
        return not _looks_generated(content)
    return False


def _secret_span(text: str, match: re.Match[str]) -> tuple[int, int] | None:
    """Return the span to redact for this key, or None when it holds no secret."""
    kind = _key_kind(match["key"])
    start = match.end()
    if (
        kind is None
        or _TEMPLATE.match(text, start)
        or (match["sep"] == "|" and not _in_table_cell(text, match.start()))
    ):
        return None
    always = bool(
        _ALWAYS.search(match["key"])
        and re.fullmatch(r"[:=]+>?", match["sep"])
        and not match["note"]
    )
    if "\n" in match["before"] + match["after"] and not match["block"]:
        if not always or _NEXT_ENV_LINE.match(text, start):
            return None

    stop = len(text) if always else _next_secret_key(text, start)
    if match["sep"] == "|":
        cell_end = text.find("|", start, stop)
        stop = stop if cell_end < 0 else cell_end
    value = _read_value(text, start, stop, always, kind)
    if value is None:
        return None
    content, end, quoted = value
    spaced = bool(match["before"] or match["after"])
    env_line = not spaced and match["sep"] == "=" and match["key"].isupper()
    expression = (
        not (quoted or env_line or _looks_generated(content)) and _EXPRESSION.fullmatch(content)
    )
    if (kind == "password" or always) and expression:
        # A password or API key may be a plain word, so only " = name(...)" counts as code.
        expression = match["sep"] == "=" and spaced and re.search(r"[.(\[]", content)
    note = not quoted and _is_chinese_note(content)
    if _is_placeholder_or_code(content) or expression or note:
        return None if quoted else _fallback_span(text, start)
    if not always and (
        _is_prose_or_code(match, kind, content, text[end : end + 1])
        or not _looks_secret(kind, content, env_line, quoted)
    ):
        return None
    return match.start(), end


def _redact_key_values(text: str) -> tuple[str, int]:
    """Replace each secret ``key: value`` pair, key included, with one marker."""
    parts: list[str] = []
    done = pos = count = 0
    while match := _KEY.search(text, pos):
        span = _secret_span(text, match)
        if span is None:
            pos = match.end()  # the value may itself be a "key=value"
            continue
        parts += [text[done : span[0]], "[REDACTED:credential]"]
        done = pos = span[1]
        count += 1
    parts.append(text[done:])
    return "".join(parts), count


_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"
)

# Order matters: credentials run first so a token is never half-eaten by a
# later pattern (an email-looking fragment inside a key, for example).
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "credential",
        re.compile(
            rf"{_START}sk-[A-Za-z0-9_-]{{8,}}"
            rf"|{_START}github_pat_[A-Za-z0-9_]{{20,}}"
            rf"|{_START}gh[pousr]_[A-Za-z0-9]{{20,}}"
            rf"|{_START}xox[baprs]-[A-Za-z0-9-]{{10,}}"
            rf"|{_START}AKIA[0-9A-Z]{{16}}{_END}"
            rf"|{_START}(?i:bearer\s+)[A-Za-z0-9._~+/-]{{8,}}=*"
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
    # Private keys go first: "private_key: -----BEGIN" would otherwise lose its
    # first word to the key/value pass and leave the rest behind.
    result, private_keys = _PRIVATE_KEY.subn("[REDACTED:credential]", text)
    result, key_values = _redact_key_values(result)
    if private_keys or key_values:
        counts["credential"] += private_keys + key_values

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
