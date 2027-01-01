"""Secrets recognised by the label next to them: ``password: x``, ``密码是 x``.

Part of ``weft.scrub``, which is the only module to call this one. A label may
stand in a key/value pair, a table header, a heading, a list or a sentence. The
weaker the label, the more the value itself has to look like a password.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

# A value after "password:" ends at whitespace, or at Chinese punctuation that
# is not followed by ASCII: that keeps the rest of a Chinese sentence without
# leaking the tail of a password like "Abc！23secret".
_PUNCT = "，。；：！？、（）「」“”"
_VALUE = rf"\S(?:[^\s{_PUNCT}]|[{_PUNCT}]+(?=[!-~]))*"

# --- "key: value" secrets -------------------------------------------------
# A small pattern finds the key and separator; plain code then decides, from
# the words in the key and the shape of the value, whether it is a secret.

_TAG = r"</?(?:b|strong|i|em|u|code|kbd|mark|span|font|label)\b[^<>\n]{0,80}>"
_LABELS_PASSWORD = "密码|密碼|口令"
_LABELS_TOKEN = "密钥|秘钥|私钥|令牌|金鑰"
_LABELS_CODE = "验证码|驗證碼|动态码|動態碼"
_KEY = re.compile(
    rf"""(?P<open>["'`*~]{{0,3}})
    (?P<key>(?<![A-Za-z0-9_.-])(?<!REDACTED:)
        (?:(?i:(?:api|access|secret|private|auth)[ ]key|(?:verification|recovery|backup)[ ]codes?)|[A-Za-z0-9_.-]+)
        |(?:{_LABELS_PASSWORD}|{_LABELS_TOKEN}|{_LABELS_CODE})\d{{0,2}})
    ["'`*~]{{0,3}}\]?(?P<note>[ ]?[（(][^（()）\n]{{1,20}}[)）])?
    (?P<before>(?:\s|{_TAG})*)(?P<sep>[是为為]?[:=：＝]{{1,3}}>?|[是为為])
    (?:[*_~`]{{1,2}}(?=\s)|(?P=open)(?=\s))?(?P<tag>(?:[ \t]*{_TAG})+)?
    (?P<block>[ \t]*[|>][+-]?[ \t]*(?=\n))?
    # "- x", "-> x" and "** x": signs in front of the value are not the value.
    (?P<after>[ \t]*(?:(?:[-–—>→~=]{{1,3}}|[*•]{{1,2}})[ \t]+)*\s*)""",
    re.VERBOSE,
)
_QUOTED = re.compile(
    r'"((?:[^"\\\n]|\\.)+)"|\'((?:[^\'\\\n]|\\.)+)\''
    r'|`([^`\n]+)`|“([^“”\n]{1,500})”'
)
# Text glued to a closing quote ('"abc"def') is still part of the value.
_GLUED = re.compile(r"(?![,;:)\]}>\"'`*.&|/])[!-~]+")
# "words like `token:`, `password:`": the closing quote does not open a value.
_LABEL_ONLY = re.compile(r"[`\"'][,.;)，。；、）]")
# Template placeholders may contain spaces, so they are read before bare values.
_TEMPLATE = re.compile(r"(?:<[A-Za-z][A-Za-z _-]*>|\$?\{\{[^{}\n]*\}\})(?![!-~])")
_BARE_ANY = re.compile(_VALUE)
_BARE_ASCII = re.compile(rf"[!-~]+(?:[{_PUNCT}]+[!-~]+)*")

# These keys were always redacted whatever the value looks like, even on the
# next line. Only placeholders and code are exempt.
_ALWAYS = re.compile(r"(?i)(?:^|[.-])(?:password|api[_-]?key)$")
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_PASSWORD_WORDS = ("password", "passwd", "passphrase", "passcode")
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
    "budget", "usage", "reset", "enabled", "required", "at", "in", "rate", "changed", "updated",
    "date", "status", "strength", "manager", "by",
}  # fmt: skip
# "pass" alone is an everyday word ("first_pass"), so it needs one of these.
_ACCOUNT_WORDS = {
    "db", "database", "smtp", "mail", "email", "user", "root", "admin", "mysql", "postgres", "pg",
    "redis", "ftp", "wifi", "login", "app",
}  # fmt: skip
_OTHER_PASS = re.compile(r"(?i:boarding|hall|mountain|bus|ski|day|season|press|free|first) $")
_OTHER_KEYS = {"primary", "foreign", "cache", "sort", "public", "partition", "row", "index"}

_PLACEHOLDERS = {
    "required", "optional", "none", "null", "nil", "undefined", "true", "false", "changeme",
    "change-me", "todo", "tbd", "n/a", "str", "string", "int", "bool", "bytes", "any",
}  # fmt: skip
_PLACEHOLDER_SHAPE = re.compile(
    r"(?:\[REDACTED:\w+\])+[\"'`)\]}.,;:!?]*"
    r"|<\|?[A-Za-z][A-Za-z _-]*\|?>|\$\{[A-Za-z_][\w.]*\}|\$[A-Z_][A-Z0-9_]*"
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
# "passwords: many people reuse them": after a plural, a word that opens a
# sentence and more plain words. Any other first word may be a password.
_PLURAL_PASSWORDS = re.compile(r"(?i:passwords|passphrases)$")
_SENTENCE = re.compile(
    r"(?i:a|all|always|an|and|any|are|avoid|can|do|don['’]t|every|for|how|if|in|is|it|keep|many"
    r"|most|must|my|never|no|not|of|on|our|people|please|should|some|store|that|the|their|these"
    r"|they|this|those|to|use|we|what|when|where|which|who|why|with|you|your),? "
    r"[a-z]+['’]?[a-z]*(?=[\s,.;:!?]|$)"
)
_NEXT_ENV_LINE = re.compile(r"[A-Z_][A-Z0-9_]*=")
# Only "&name=" ends a parameter, so "?password=a&b" is still removed whole.
_NEXT_PARAMETER = re.compile(r"&(?=[A-Za-z0-9_.%\[\]-]{1,64}=)")


def _key_kind(key: str) -> str | None:  # pylint: disable=too-many-return-statements
    """Classify a key by its whole words: ``"password"``, ``"token"``, ``"key"`` or none.

    ``"loose"`` is for "pass" and "pw": they are everyday words too, so their
    value must look like a password.
    """
    key = key.rstrip("0123456789")
    words = [w.lower() for w in _WORDS.findall(key)]
    while words and words[-1].isdigit():
        words.pop()
    # "passwords:" holds passwords too; "tokens:" stays kept on purpose, since
    # it so often counts LLM tokens rather than holding one.
    singular = [w[:-1] if w.endswith("s") else w for w in words]
    if words and ({words[-1], singular[-1]} & _METADATA_WORDS or "per" in words):
        return None
    if words in (["pass"], ["pw"], ["pin"], ["passcode"]):
        # A PIN is an everyday word too (a bowling pin, a GPIO pin), so the
        # value must look like one: digits, or a generated-looking string.
        return "loose"
    if (
        re.fullmatch(_LABELS_PASSWORD, key)
        or any(w.endswith(_PASSWORD_WORDS) or w == "pwd" for w in singular)
        or (words[-1:] == ["pass"] and _ACCOUNT_WORDS.intersection(words))
    ):
        return "password"
    if (
        words in (["otp"], ["totp"])
        or re.fullmatch(_LABELS_CODE, key)
        or (
            words[-1:] in (["code"], ["codes"])
            and {"recovery", "backup", "verification", "otp", "totp", "2fa", "mfa"}
            .intersection(words)
        )
    ):
        return "code"  # "recovery codes:", "verification code:", "验证码："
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
        bare.rstrip(".)]}\"'").casefold() in _PLACEHOLDERS
        or _PLACEHOLDER_SHAPE.fullmatch(bare) is not None
        or _CODE_SHAPE.match(bare) is not None
    )


def _is_chinese_note(value: str) -> bool:
    """True for ``请联系管理员获取``, unless something in it could be the secret."""
    return _CHINESE_NOTE.match(value) is not None and all(
        re.fullmatch(r"\d{1,3}", part) or _PLACEHOLDER_SHAPE.fullmatch(part)
        for part in re.findall(r"[!-~]+", value)
    )


def looks_generated(value: str) -> bool:
    """True for text with a digit, or with letter case jumping about (``PmtKCVHq``)."""
    if re.search(r"\d", value):
        return True
    value = value[:64]
    jumps = sum(a.isalpha() and b.isalpha() and a.isupper() != b.isupper()
                for a, b in zip(value, value[1:]))  # fmt: skip
    return len(value) >= 8 and jumps / len(value) > 0.34  # camelCase stays below


# Words and numbers with a digit or sign in them that are not passwords.
_ORDINARY = re.compile(
    r"(?:19|20)\d\d|\d{4}[-/.]\d{1,2}(?:[-/.]\d.*)?|\d{1,2}[-/.:]\d{1,2}(?:[-/.:]\d.*)?"
    r"|v?\d+(?:\.\d+)+[\w.+-]*|\d{1,3}(?:,\d{3})+.*|\d+[-~/x]\d+"
    r"|[$€£]\d.*|\d[\d.]*(?i:%|[kcm]?m|k?g|[kmgt]b?|m?s|h|px|pt|th|st|nd|rd|am|pm"
    r"|bytes|bits|chars|days|hours|mins?|times)"
    r"|(?i:wpa\d?(?:[-/]\w+)*|utf-?\d+)"
    r"|\[\[.*|#[\w/-]*|@[A-Za-z][\w.-]*"
    r"|(?:~|\.{1,2})?/.*|[a-z]+://.*|(?:[A-Z_][A-Z0-9_]*|[a-z_]+)=.*"
    r"|.*[(\[]\w*[)\]].*|[^@]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)


def _is_password_shaped(value: str, shortest: int = 6) -> bool:
    """True for ``hunter2Xq9``, ``p@ssword`` and ``123456``.

    Used where the label is weak evidence, so words, dates, versions, amounts,
    links and tags must not pass. A digits-only value needs six digits, unless
    ``shortest`` says the label is a strong one.
    """
    core = value.strip("*_~`\"'“”,;:.!?")
    if len(core) < shortest or not core.isascii() or " " in core:
        return False
    if _ORDINARY.fullmatch(core) or _is_placeholder_or_code(core):
        return False
    if core.isdigit():
        return len(core) >= shortest
    return looks_generated(core) or re.search(r"\w[!@#$%^*]\w", core) is not None


def _looks_secret(  # pylint: disable=too-many-return-statements
    kind: str, value: str, env_line: bool, quoted: bool
) -> bool:
    """Decide by shape, so prose and code after a key-like word are kept."""
    if kind == "loose":
        return _is_password_shaped(value, 4)
    if kind == "code":
        # A one-time or recovery code is often plain digits, which the token
        # rules below would keep as a price. The label is the evidence here;
        # a warning phrase after it ("验证码：请勿告诉他人") is not shaped like one.
        return len(value) >= 4 and (value.isdigit() or _is_password_shaped(value, 4))
    if kind == "password":
        # A password may itself be Chinese ("密码：我的中文口令123"); the key
        # already named it a password, so non-ASCII is not prose evidence here.
        return len(value) >= 4
    # Chinese glued to a token must not hide it: judge the ASCII head alone too.
    if not value.isascii():
        head = re.match(r"[!-~]+", value)
        if head and _looks_secret(kind, head.group(), env_line, quoted):
            return True
        prose = "\u4e00" <= value[0] <= "\u9fff"  # "令牌：访问凭证，OAuth 里最常见"
        if (prose or not re.search(rf"[{_PUNCT}]", value)) and not looks_generated(value):
            return False
    core = value.rstrip(".,;:!?)]}")
    generated = looks_generated(core)
    if kind == "key":
        return len(core) >= 8 and generated and re.search(r"[A-Za-z]", core) is not None
    # No digit: quoted text needs a symbol, bare text one that prose lacks.
    symbol = r"[^A-Za-z' ]" if quoted else r"[^A-Za-z'/_.-]"
    return (
        len(core) >= 6
        and not _PRICE_OR_DATE.fullmatch(core)
        and (generated or (env_line and len(core) >= 8) or re.search(symbol, core) is not None)
    )


# Values are judged by their first characters, so that a long run without spaces
# is not read again for every key in it. A longer secret is still removed whole.
_VALUE_WINDOW = 500


def _next_secret_key(text: str, start: int, end: int) -> int:
    """Return where the next secret key inside ``start:end`` begins, or ``end``.

    A value stops there. In ``token: password: x`` the word ``password`` is a
    key, not the token, and swallowing it would leave ``x`` in the clear.
    """
    pos = start
    while (match := _KEY.search(text, pos, end + 40)) and match.start() < end:
        if _key_kind(match["key"]):
            return match.start()
        pos = match.end()
    return end


def _read_value(
    text: str, start: int, always: bool, kind: str
) -> tuple[str, int, bool] | None:
    """Read the value at ``start``: content without quotes, its end, and if it was quoted."""
    if quoted := _QUOTED.match(text, start):
        if glued := _GLUED.match(text, quoted.end()):
            return text[start : glued.end()], glued.end(), False
        return next(g for g in quoted.groups() if g is not None), quoted.end(), True
    if always:
        bare = _BARE_ANY.match(text, start, start + _VALUE_WINDOW)
        return (bare.group(), bare.end(), False) if bare else None
    stop = _next_secret_key(text, start, min(start + _VALUE_WINDOW, len(text)))
    bare = _BARE_ASCII.match(text, start, stop)
    if kind in ("password", "token", "code"):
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
    limit = start + 2 * _VALUE_WINDOW
    match = _TYPED_DEFAULT.match(text, start, limit) or _FALLBACK.match(text, start, limit)
    if match is None:
        return None
    literal = match[1][1:-1]
    if _key_kind(literal) or _is_placeholder_or_code(literal) or len(literal) < 4:
        return None  # config.get("db", "password") names a key, it holds no secret
    return match.span(1)


def _url_parameter(text: str, start: int, end: int) -> str:
    """Cut ``x&page=2`` in ``?token=x&page=2`` down to ``x``."""
    following = _NEXT_PARAMETER.search(text, start, end + 65)
    return text[start : min(end, following.start()) if following else end]


def _is_prose_or_code(match: re.Match[str], kind: str, content: str, after: str) -> bool:
    """Rules, sentences and expressions that only look like ``key: secret``."""
    if _LENGTH_RULE.fullmatch(content) and (after in tuple("位个個字") or "-" in content[1:4]):
        return True  # "密码：6-20位"
    if re.fullmatch(r"(?:至少|最少|不少于|不超过)?\d+(?:[-~]\d+)?[位个個字](?:以上|以下)?", content):
        return True  # "密码：至少8位"
    if match["sep"] in "是为為" or match["note"]:
        # "密码是bcrypt", "密码是什么，3分钟就懂", "password (optional): leave blank"
        if match["sep"] in "是为為" and (kind != "password" or content[0] in "什哪啥谁多"):
            return True
        return not looks_generated(content)
    return False


# "财富密码：定投指数基金", "摩斯密码：短音是点", "绕口令：吃葡萄": a figure of speech, a
# cipher or a tongue twister, as long as nothing after it could be typed as a password.
_FIGURE_OF_SPEECH = re.compile(
    r"(?:(?:财富|幸福|健康|长寿|成功|快乐|生命|人生|基因|文化|历史|流量|摩斯|摩尔斯|凯撒)的?密码|绕口令)$"
)
_NOT_TYPED = re.compile(r"[：:]?\s*[^\sA-Za-z0-9]{2,}(?:\s|\Z)")


def _is_not_a_label(match: re.Match[str], kind: str) -> bool:
    """True for a label quoted on its own (`token:`), "boarding pass:" and "财富密码："."""
    text, start = match.string, match.start()
    if _FIGURE_OF_SPEECH.search(text[max(0, start - 5) : match.end("key")]):
        return _NOT_TYPED.match(text, match.end()) is not None
    if match["open"][-1:] in tuple("`\"'") and _LABEL_ONLY.match(text, match.end()):
        return True
    return kind == "loose" and _OTHER_PASS.search(text[max(0, start - 12) : start]) is not None


def _holds_no_value(match: re.Match[str], content: str, end: int) -> bool:
    """Signs, the next key, JSON or the key's own name are not a value."""
    if not re.search(r"[^\W_]", content) or content.startswith(("```", "~~~")):
        return len(content) < 4 or "\n" in match["after"]
    if content.startswith(('{"', "{'")) or content.rstrip("),;").lower() == match["key"].lower():
        return True  # '"password": {"type": ...', "login(password=password)"
    if content[-1] not in ":=：＝":
        return False
    following = _KEY.match(match.string, match.end(), end + 1)  # "password: token: x"
    return bool(following and following.end("sep") == end and _key_kind(following["key"]))


def _secret_span(text: str, match: re.Match[str]) -> tuple[int, int] | None:
    """Return the span to redact for this key, or None when it holds no secret."""
    kind = _key_kind(match["key"])
    start = match.end()
    if kind is None or _TEMPLATE.match(text, start) or _is_not_a_label(match, kind):
        return None
    always = bool(
        _ALWAYS.search(match["key"])
        and re.fullmatch(r"[:=]+>?", match["sep"])
        and not match["note"]
    )
    if "\n" in match["before"] + match["after"] and not match["block"]:
        # Other keys reach the next line only as in redact_below_labels().
        if not always or match["tag"] or _NEXT_ENV_LINE.match(text, start):
            return None

    value = _read_value(text, start, always, kind)
    if value is None or _holds_no_value(match, value[0], value[1]):
        return None
    content, end, quoted = value
    if not quoted and text[max(0, match.start() - 1) : match.start()] in ("?", "&"):
        content = _url_parameter(text, start, end)
        end = start + len(content)
        kind = "password"  # nobody writes prose there, so any shape will do
    if not _is_secret_value(match, kind, value=(content, end, quoted), always=always):
        return None if quoted else _fallback_span(text, start)
    if end >= start + _VALUE_WINDOW and not quoted:
        end = _BARE_ANY.match(text, start).end()
    return start if match["tag"] else match.start(), end


def _is_secret_value(
    match: re.Match[str], kind: str, value: tuple[str, int, bool], always: bool
) -> bool:
    """Judge the value that was read for a key."""
    content, end, quoted = value
    text, start = match.string, match.end()
    spaced = bool(match["before"] or match["after"])
    env_line = not spaced and match["sep"] == "=" and match["key"].isupper()
    expression = (
        not (quoted or env_line or looks_generated(content)) and _EXPRESSION.fullmatch(content)
    )
    if (kind == "password" or always) and expression:
        # A password or API key may be a plain word, so only " = name(...)" counts as code.
        expression = match["sep"] == "=" and spaced and re.search(r"[.(\[]", content)
    note = not quoted and (
        _is_chinese_note(content)
        or (_PLURAL_PASSWORDS.search(match["key"]) and _SENTENCE.match(text, start))
    )
    if _is_placeholder_or_code(content) or expression or note:
        return False
    return always or not (
        _is_prose_or_code(match, kind, content, text[end : end + 1])
        or not _looks_secret(kind, content, env_line, quoted)
    )


def replace_spans(
    text: str, spans: Iterable[tuple[int, int]], category: str = "credential"
) -> tuple[str, int]:
    """Put a marker in place of each span, given in order, and count them."""
    parts: list[str] = []
    done = 0
    for start, end in spans:
        parts += [text[done:start], f"[REDACTED:{category}]"]
        done = end
    parts.append(text[done:])
    return "".join(parts), len(parts) // 2


def key_value_spans(text: str) -> Iterator[tuple[int, int]]:
    """Find each secret ``key: value`` pair, key included."""
    pos = 0
    while match := _KEY.search(text, pos):
        pos = match.end()  # the value may itself be a "key=value"
        if span := _secret_span(text, match):
            yield span
            pos = span[1]


# --- Passwords whose label is not "key: value" -----------------------------
# A table header, a heading, a line of its own, or a sentence. The label stays
# readable here and only the value goes.

_MARKUP = re.compile(rf"{_TAG}|[*_~`#>]+")
# "密码长度", "修改密码": about a password, not in front of one.
_ABOUT_PASSWORDS = re.compile(
    rf"(?:{_LABELS_PASSWORD})(?:长度|强度|规则|策略|提示|类型|要求|位数|有效期|更新|修改|管理)"
    r"|(?:修改|更改|忘记|找回)密码|(?i:\b(?:change|forgot)\b)"
)


def _label_kind(label: str) -> str | None:
    """Classify a table header or a line such as ``## WiFi 密码（新）``."""
    env_name = re.fullmatch(r"\s*[A-Z0-9]+(?:_[A-Z0-9]+)+\s*", label)  # STRIPE_KEY
    label = _MARKUP.sub(" ", label)
    if len(label) > 80 or _ABOUT_PASSWORDS.search(label):
        return None
    if re.search(_LABELS_PASSWORD, label):
        return "password"
    if re.search(_LABELS_CODE, label):
        return "code"
    if re.search(_LABELS_TOKEN, label):
        return "token"
    kind = _key_kind("_".join(re.findall(r"[A-Za-z0-9]+", label)))
    if kind == "key":
        return "token" if env_name else None  # "SHORTCUT KEY" is a plain heading
    return kind


_SHORTEST = {"password": 4, "loose": 6, "token": 6, "code": 4}
_CELL_EDGE = re.compile(r"(?<!\\)\|")
_TABLE_RULE = re.compile(r"[ \t>]*\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*")


def _cell_spans(cell: str, kind: str) -> Iterator[tuple[int, int]]:
    """Find the words of a table cell that look like a password."""
    for word in re.finditer(r"[*_~]*([^\s`]*[^\s`*_~])", cell):
        core = word[1]
        # "我的中文口令123" is one, "每90天更换" and "8位以上" are not.
        chinese = not core.isascii() and re.search(r"\d[!-~]*$", core[-40:])
        # "x=1" is an assignment in running text, but not as the whole cell.
        shape = core.replace("=", "x") if word.group() == cell.strip() else core
        if _is_password_shaped(shape, _SHORTEST[kind]) or (chinese and len(core) >= 6):
            yield word.span(1)


def redact_tables(text: str) -> tuple[str, int]:
    """Redact cells below or to the right of a cell that names a password."""
    if "|" not in text:
        return text, 0
    lines = text.split("\n")
    count = 0
    columns: dict[int, str] | None = None  # None outside a table
    for number, line in enumerate(lines):
        below = lines[number + 1] if number + 1 < len(lines) else ""
        if "|" not in line:
            columns = None
            continue
        cells = _CELL_EDGE.split(line)
        first = int(len(cells) > 1 and not cells[0].strip(" \t>"))
        if "|" in below and "-" in below and _TABLE_RULE.fullmatch(below):
            kinds = {i - first: _label_kind(cell) for i, cell in enumerate(cells)}
            columns = {column: kind for column, kind in kinds.items() if kind}
            continue
        if _TABLE_RULE.fullmatch(line) or (columns is None and not first and len(cells) < 4):
            continue
        beside = None  # the kind of the cell on the left
        for i in range(first, len(cells)):
            kind = (columns or {}).get(i - first) or beside
            redacted = 0
            if kind:
                cells[i], redacted = replace_spans(cells[i], _cell_spans(cells[i], kind))
                count += redacted
            beside = None if redacted else _label_kind(cells[i])
        lines[number] = "|".join(cells)
    return "\n".join(lines), count


# A line of its own: "- x", "> x", "1. x", "- wifi: x", "`x`".
_VALUE_LINE = re.compile(
    r"(?P<sign>[ \t]*(?:(?:[-+*•>]|\d{1,2}[.)])[ \t]+|>|\[[ xX]\][ \t]+)*)"
    r"(?P<name>[^\s:：|][^\n:：|]{0,30}(?::[ \t]+|：[ \t]*))?"
    r"(?:(?P<quote>[*_~`\"']{1,3})(?P<quoted>[!-~]+)(?P=quote)|“?(?P<bare>[!-~]+)”?)[ \t]*"
)
_VALUE_SIGN = re.compile(r"[ \t]*(?:[-+*•>]|\d{1,2}[.)]|```|~~~)")
_FENCE = re.compile(r"[ \t>]*(?:```|~~~)[\w-]*[ \t]*")
_TAG_END = re.compile(rf"[:：][ \t]*{_TAG}[ \t]*$")
# "密码：" with the bare value below reads like "密码：x", so the label goes too.
_LABEL_AT_END = re.compile(
    rf"(?:{_LABELS_PASSWORD}|{_LABELS_TOKEN}|(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]+)[ \t]*[:：][ \t]*$"
)


def _redact_value_line(line: str, kind: str) -> tuple[str, bool] | None:
    """Redact a line that holds just a password; also say if it is a list entry."""
    match = _VALUE_LINE.fullmatch(line)
    if match is None:
        return None
    signed = bool(match["sign"].strip())
    # "Username: bob1234" below "Password:" is the next label, "- wifi: x" is an entry.
    if match["name"] and not signed:
        return None
    start, end = match.span("quoted" if match["quoted"] else "bare")
    if not _is_password_shaped(line[start:end], _SHORTEST[kind]):
        return None
    return f"{line[:start]}[REDACTED:credential]{line[end:]}", signed


def redact_below_labels(text: str) -> tuple[str, int]:
    """Redact passwords on the lines after ``密码：``, ``**Password:**`` or ``## 密码``."""
    lines: list[str] = []
    count = 0
    kind = None  # of the label above
    fenced = heading = False
    given = text.split("\n")
    for line, below in zip(given, [*given[1:], ""]):
        blank = not line.strip() and (heading or _VALUE_SIGN.match(below))
        if kind and _FENCE.fullmatch(line):
            kind = None if fenced else kind
            fenced = True
        elif kind and blank:
            pass
        elif kind and (redacted := _redact_value_line(line, kind)):
            below_kind, _ = _label_line_kind(line)
            line, signed = redacted
            count += 1
            if not (fenced or signed):  # only a list or a code block holds several
                kind = below_kind
                if label := _LABEL_AT_END.search(lines[-1]):
                    line = lines.pop()[: label.start()] + line.strip()
        else:
            kind, heading = _label_line_kind(line)
            fenced = False
        lines.append(line)
    return "\n".join(lines), count


def _label_line_kind(line: str) -> tuple[str | None, bool]:
    """Classify a line that ends in a colon or is a heading; also say if it is one."""
    heading = line.lstrip(" \t>").startswith("#")
    ends = heading or line.rstrip(" \t*_~`").endswith((":", "：")) or _TAG_END.search(line)
    return (_label_kind(line) if ends and len(line) < 200 else None), heading


# "密码改成x", "密码 x", "token是x", "Password - x", "Password for wifi: x", "password is x".
_SENTENCE_LABEL = re.compile(
    rf"""(?:(?:(?<!忘记)(?:{_LABELS_PASSWORD})|{_LABELS_TOKEN}|{_LABELS_CODE}
        |(?<![A-Za-z0-9])(?i:token|api[ ]?key|pwd)(?=[是为為]))
        [ \t]*(?:(?:改成|改为|改為|设为|設為|设成|设置为|设置成|换成|更新为|就是|如下|是|为|為)
        [ \t]*[:：]?|[-=]>|→|[-–—]+[ ]?)?
    |(?<![A-Za-z0-9])(?i:passwords?|passwd|passphrase|passcode|pwd|pw|token|api[ _-]?key|secret|(?:verification|recovery|backup)[ ]codes?)
        (?:(?:[ ]\d{{1,2}}|[ ](?:for|to|of|on|at)[ ][^\n:：=|]{{1,40}}?)[ ]*[:：=]
        |(?:[ ](?:for|to|of|on|at)[ ][^\n:：=|]{{1,40}}?)?
            (?:(?:[ ](?:is|was))?[ ](?:set|changed)[ ]to|[ ](?:is|was)(?:[ ]now)?|[ ]*(?:[-=]>|→)|[ ][-–—][ ])[:：]?)
    )[ \t]*[*_`"'“(（「【]{{0,3}}(?P<value>[!-~]{{4,500}})(?P<after>[位个個次年天元]?)""",
    re.VERBOSE,
)


def sentence_spans(text: str) -> Iterator[tuple[int, int]]:
    """Find ``x`` in ``the wifi password is x`` when it has the shape of a password."""
    pos = 0
    while match := _SENTENCE_LABEL.search(text, pos):
        start = pos = match.start("value")
        value = match["value"].rstrip("*_~`\"'.,;:)]}")
        token = re.match(rf"(?i:token|api|secret)|{_LABELS_TOKEN}", match.group())
        counted = value.isdigit() and match["after"]  # "密码 100000次"
        if counted or not _is_password_shaped(value, 8 if token else 6):
            continue
        pos = start + len(value)
        if len(match["value"]) == _VALUE_WINDOW:
            pos = _BARE_ANY.match(text, start).end()
        yield start, pos
