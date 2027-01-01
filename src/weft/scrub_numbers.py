"""Phone, ID card and payment card numbers. Part of ``weft.scrub``."""

from __future__ import annotations

import re
from collections.abc import Iterator

# --- Phone numbers ---------------------------------------------------------
# Ten digits may be a phone number, a timestamp or an order number. Capture
# cannot be undone, so a number is redacted only when its structure is that of
# a phone number, or when a word such as "phone" or "电话" stands right before it.

# Numbers are looked up in a copy with full-width characters made ASCII. Each
# character maps to one character, so a position is valid in both texts.
NARROW = str.maketrans("０１２３４５６７８９（）＋－．\u3000\u00a0\u2010\u2011\u2013",
                        "0123456789()+-.  ---")  # fmt: skip
_PHONE = re.compile(
    r"""(?<![A-Za-z0-9.])(?:
    # 415-555-0132, (415) 555-0132, 1.415.555.0132: grouped 3-3-4, any digits.
    # With spaces only 400/800 numbers, as "128 256 1024" is just three numbers.
    (?:\+?1[ .-]?)?(?:\(\d{3}\)[ .-]?\d{3}[ .-]?|\d{3}[.-]\d{3}[.-]|[48]00[ ]\d{3}[ ])\d{4}
    # 13800138000: Chinese mobile numbers are 11 digits and start with 13-19.
    |(?:(?:\+|00)?86[ -]?)?1[3-9]\d
        (?:[ -]?\d{4}[ -]?\d{4}|\.\d{4}\.\d{4}|\d[ -]\d{3}[ -]?\d{4}|\d\d[ -]\d{6})
    # 4155550132, 415 555 0132: North American area codes and exchanges start with 2-9, which
    # rules out Unix timestamps. "702-3456789-1234567" is an order number.
    |(?P<nanp>(?:\+?1[ .-]?)?[2-9]\d\d[ -]?[2-9]\d\d[ -]?\d{4})(?!-\d{7}(?!\d))
    # +44 20 7946 0958, 0044 20 7946 0958, +33 6 12 34 56 78.
    |(?:\+|00(?=\d{1,3}[ .-]))[1-9]\d{0,2}[ .-]?\(?\d{2,4}\)?[ .-]?\d{3,4}[ .-]?\d{4}
    |\+[2-9](?:[ .-]?(?:\(\d{1,4}\)|\d)){9,13}
    # 010-8888-6666, (0755) 12345678, 020 7946 0958: an area code with its leading 0.
    |(?P<trunk>(?:\(0\d{1,3}\)[ -]?|(?<!\d-)0[1-9]\d{0,2}[ -])\d{3,4}[ -]?\d{4})
    |0\d{1,3}\.\d{3,4}\.\d{4}
    # 44 20 7946 0958: a common country code without its plus.
    |(?<!\d-)(?:44|33|49|61|65|81|82|86|91|852|853|886)[ -]\d{1,4}[ -]\d{3,4}[ -]?\d{4}
    # Anything else needs a phone word in front.
    |(?P<loose>(?<!\d-)(?<!_)\+?
        (?:\d{1,3}?[ .-]?\(?\d{2,4}\)?[ .-]?\d{3,4}[ .-]?\d{4}|\d{10,12}))
    )(?![A-Za-z0-9])""",
    re.VERBOSE,
)
_PHONE_WORD = re.compile(
    r"(?:(?<!REDACTED:)(?<![a-z])(?i:(?:tele|cell)?phones?|tel|mobile|cell|call(?:ed|s)?|fax"
    r"|whatsapp|wa\.me|sms|dial(?:ed)?|contact)(?![a-z])"
    r"|电话|電話|手[机機](?![壳屏膜])|座机|致电|拨打|热线|传真|联系方式)[^\d\n]{0,12}$"
)
_ID_WORD = re.compile(
    r"(?:(?<![a-z])(?i:order|invoice|isbn(?:-10)?|doi|tracking|ticket|case|sku|serial|ref|[up]?id"
    r"|timestamp|ts|epoch|usd|rmb|cny|eur|confirmation|booking|reference|pmi|part)(?![a-z])"
    r"|订单|单号|编号|流水|发票|快递|时间戳|金额|余额|存款|退货|预[订定]|会议"
    # "确认号", "准考证号": any number with a name, except those that lead to a person.
    r"|(?<![账帐卡信方Q\d])号(?!码))[^\d\n]{0,12}$"
    # Glued: "ORD-", "?id=", "#", "$", "/status/", "2026-10-14-0930-".
    r"|(?:[A-Z]{2,}-|(?<!\d)/|10\.\d{4,9}/|[=#$¥€£]|(?<!\d)\d{1,8}-)$"
)
_UNIT = re.compile(r"\.\d| ?(?:[日美欧韩]?元|%|(?:bytes|ms)(?![a-z]))")
_FIRST_DIGITS = re.compile(r"\D*\d+")
_INT_LIMITS = {"2147483647", "2147483648", "4294967295", "4294967296"}
# "400 800 1600", "512 640 1024": sets, metres and layer sizes.
_ROUND = re.compile(r"\d\d0 \d\d0 \d\d00|\d{3} \d{3} (?:1024|2048|4096)")
_CARD_START = re.compile(r"(?:2[2-7]|[3-6]\d)\d\d[ -]$")
_CLOCK = re.compile(r"(?:[01]\d|2[0-3])[0-5][05]")
_CLOCK_OR_YEAR = re.compile(rf"{_CLOCK.pattern}|(?:19|20)\d\d")


def _is_phone(match: re.Match[str]) -> bool:
    """Judge an ambiguous match by its groups of digits and the text around it."""
    number, text = match.group(), match.string
    before = text[max(0, match.start() - 40) : match.start()]
    groups = re.findall(r"\d+", number)
    phone_word = _PHONE_WORD.search(before) is not None
    if match["loose"]:
        # "phone survey, 2001-2003 2005" is not a phone number.
        return phone_word and not all(map(_CLOCK_OR_YEAR.fullmatch, groups))
    if phone_word:
        return True
    if match["trunk"]:
        return not _is_timetable(groups, before)
    if _ROUND.fullmatch(number) or _is_slug(number, before):
        return False
    if match["nanp"] and re.fullmatch(r"[\d ]+", number):
        return not (
            _ID_WORD.search(before)
            or _UNIT.match(text, match.end())
            or _in_identifier(match)
            or number in _INT_LIMITS
            or number.endswith("00000")  # a round amount
        )
    return True


def _is_timetable(groups: list[str], before: str) -> bool:
    """True for "0930-1030 1400", and for "05 0930-1130" where 05 is a day."""
    if len(groups[0]) == 2:
        return all(map(_CLOCK_OR_YEAR.fullmatch, groups[1:]))
    # Four groups of four are a card number.
    return [len(group) for group in groups] == [4, 4, 4] and bool(
        all(map(_CLOCK.fullmatch, groups)) or _CARD_START.search(before)
    )


def _is_slug(number: str, before: str) -> bool:
    """True for "plans-199-299-1299", numbers of a title joined by capture."""
    return bool(
        re.fullmatch(r"(?:1-)?\d{3}-\d{3}-\d{4}", number)
        and re.search(r"[a-z\u4e00-\u9fff]-(?:1-)?$", before)
        and (
            not re.match(r"[2-9]\d\d-[2-9]", number[-12:])
            or _ROUND.fullmatch(number[-12:].replace("-", " "))
        )
    )


def _in_identifier(match: re.Match[str]) -> bool:
    """True for ``x_4155550132_y``; a file name such as ``Bob_4155550132.md`` is not one."""
    before = match.string[max(0, match.start() - 2) : match.start()]
    after = match.string[match.end() : match.end() + 2]
    return bool(re.fullmatch(r"[A-Za-z0-9]__[A-Za-z]", before + after))


# --- ID card, payment card and IBAN numbers --------------------------------
# All three carry a check digit, so a match is hardly ever an ordinary number.
_ID_CARD = re.compile(r"(?<![A-Za-z0-9.])[1-9]\d{5}(?:19|20)\d{9}[0-9Xx](?![A-Za-z0-9])")
_ID_CARD_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
# Visa, Mastercard, UnionPay, Discover and Amex: 15 to 19 digits, plain or in groups.
_CARD = re.compile(
    r"(?<![A-Za-z0-9.])(?<!\d[ -])"
    r"(?:(?:4\d|5[1-5]|2[2-7]|6[25])\d{2}([ -]?)\d{4}\1\d{4}\1\d{4}(?:\1\d{1,3})?"
    r"|3[47]\d{2}[ -]?\d{6}[ -]?\d{5})(?![A-Za-z0-9]|[ -]\d)"
)


def _is_id_card(match: re.Match[str]) -> bool:
    """A Chinese resident ID: region, birth date, sequence and a check character."""
    number = match.group().upper()
    month, day = int(number[10:12]), int(number[12:14])
    total = sum(int(digit) * weight for digit, weight in zip(number, _ID_CARD_WEIGHTS))
    return 1 <= month <= 12 and 1 <= day <= 31 and "10X98765432"[total % 11] == number[17]


def _is_card(match: re.Match[str]) -> bool:
    """A payment card: the Luhn check holds and no word says it is an order number."""
    digits = [int(char) for char in match.group() if char.isdigit()][::-1]
    total = sum(digits[0::2]) + sum(sum(divmod(2 * digit, 10)) for digit in digits[1::2])
    before = match.string[max(0, match.start() - 40) : match.start()]
    return total % 10 == 0 and not (_ID_WORD.search(before) or _in_identifier(match))


# An IBAN is a country code, two check digits and up to 30 more characters,
# often written in groups of four. Uppercase only: a lowercase run of that
# shape is far more likely to be an identifier in code.
_IBAN = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?"
    r"(?![A-Za-z0-9])"
)
# How long each country's IBAN is. A country not listed here is not checked,
# so a made-up code with a lucky check digit is still kept.
_IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16,
    "BG": 22, "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28,
    "CZ": 24, "DE": 22, "DJ": 27, "DK": 18, "DO": 28, "EE": 20, "EG": 29,
    "ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23,
    "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23,
    "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28,
    "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27,
    "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18,
    "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24,
    "RS": 22, "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24,
    "SM": 27, "SO": 23, "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26,
    "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}  # fmt: skip


def _is_iban(match: re.Match[str]) -> bool:
    """An IBAN: the country's length, and the mod-97 check digit holds."""
    number = match.group().replace(" ", "")
    if _IBAN_LENGTHS.get(number[:2]) != len(number):
        return False
    # Move the first four characters to the end, read letters as numbers
    # (A=10 .. Z=35), and the whole thing must leave remainder 1 mod 97.
    rearranged = number[4:] + number[:4]
    remainder = 0
    for char in rearranged:
        digits = char if char.isdigit() else str(ord(char) - 55)
        for digit in digits:
            remainder = (remainder * 10 + int(digit)) % 97
    return remainder == 1


def id_number_spans(narrow: str) -> Iterator[tuple[int, int]]:
    """Find ID card, payment card and IBAN numbers."""
    spans = [m.span() for m in _ID_CARD.finditer(narrow) if _is_id_card(m)]
    spans += [m.span() for m in _CARD.finditer(narrow) if _is_card(m)]
    spans += [m.span() for m in _IBAN.finditer(narrow) if _is_iban(m)]
    done = 0
    for start, end in sorted(set(spans)):
        if start >= done:
            yield start, end
            done = end


def phone_spans(narrow: str) -> Iterator[tuple[int, int]]:
    """Find phone numbers."""
    pos = 0
    while match := _PHONE.search(narrow, pos):
        if _is_phone(match):
            yield match.span()
            pos = match.end()
        else:
            # A real number may start at the next group: "2024 4155550132".
            pos = _FIRST_DIGITS.match(narrow, match.start()).end()
