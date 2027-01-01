"""Table-driven tests for the scrubber: the core privacy rules, one case per row."""

import time
from datetime import datetime, timezone

import pytest

from weft.capture import capture
from weft.scrub import scrub
from weft.vault import Vault


def categories(result):
    """Map a result's report to {category: count} for easy assertions."""
    return {r.category: r.count for r in result.redactions}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("-----BEGIN PRIVATE KEY-----\nabc no end", "[REDACTED:credential]"),
        ("password:\nhunter2 tail", "[REDACTED:credential] tail"),
        ("my key is sk-abc123XYZ today", "my key is [REDACTED:credential] today"),
        ("token ghp_abcdefghijklmnopqrstuvwxyz0123", "token [REDACTED:credential]"),
        (
            "pat github_pat_11ABCDEFG0123456789_abcdefghijKLMNOP done",
            "pat [REDACTED:credential] done",
        ),
        ("slack xoxb-1234567890-abcdef", "slack [REDACTED:credential]"),
        ("aws AKIAABCDEFGHIJKLMNOP key", "aws [REDACTED:credential] key"),
        ("Authorization: Bearer abc.def-ghi_123=", "Authorization: [REDACTED:credential]"),
        ("password: hunter2 is bad", "[REDACTED:credential] is bad"),
        ("API_KEY=abcd1234", "[REDACTED:credential]"),
        (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
            "[REDACTED:credential]",
        ),
    ],
)
def test_credentials_are_redacted(text, expected):
    """Each credential shape is replaced by a visible marker."""
    assert scrub(text).scrubbed_text == expected


@pytest.mark.parametrize(
    "text",
    ["write to paul@example.com today", "a.b+tag@sub.example.co.uk"],
)
def test_emails_are_redacted(text):
    """Email addresses are replaced and counted once each."""
    result = scrub(text)
    assert "@" not in result.scrubbed_text
    assert categories(result) == {"email": 1}


@pytest.mark.parametrize(
    "text",
    ["call +1 415 555 0132 now", "tel: (415) 555-0132", "+44 20 7946 0958"],
)
def test_phone_numbers_are_redacted(text):
    """Common phone formats are redacted."""
    result = scrub(text)
    assert "[REDACTED:phone]" in result.scrubbed_text
    assert categories(result) == {"phone": 1}


@pytest.mark.parametrize(
    "text",
    [
        "meeting on 2026-10-14 at 09:30",
        "version 3.14.2 shipped",
        "port 8080 and 443",
        "I had 3 notes",
        "order 1234567890123 shipped",
        "build 20261014123456",
    ],
)
def test_ordinary_numbers_are_left_alone(text):
    """Dates, versions and short numbers are not mistaken for phone numbers."""
    result = scrub(text)
    assert result.scrubbed_text == text
    assert not result.redactions


def test_clean_text_passes_through_unchanged():
    """Text with nothing sensitive is returned as-is, with an empty report."""
    text = "Deterministic tools beat clever prompts for filing."
    result = scrub(text)
    assert result.scrubbed_text == text
    assert not result.redactions


def test_report_counts_each_category():
    """The report counts by category; it never includes the matched text."""
    text = "a@x.com and b@y.org, key sk-abc123XYZ"
    result = scrub(text)
    assert categories(result) == {"credential": 1, "email": 2}
    assert "a@x.com" not in repr(result.redactions)


def test_configured_terms_are_redacted_case_insensitively():
    """User-configured terms are matched literally, ignoring case."""
    result = scrub("Acme Corp rollout, acme corp budget", terms=["Acme Corp"])
    assert result.scrubbed_text == "[REDACTED:term] rollout, [REDACTED:term] budget"
    assert categories(result) == {"term": 2}


def test_longer_terms_win_over_shorter_ones():
    """A term that contains another term is redacted as one span."""
    result = scrub("Project Falcon Core", terms=["Falcon", "Project Falcon"])
    assert result.scrubbed_text == "[REDACTED:term] Core"
    assert categories(result) == {"term": 1}


def test_terms_are_escaped_not_treated_as_regex():
    """A term with regex metacharacters is matched literally."""
    result = scrub("cost is a+b today", terms=["a+b"])
    assert result.scrubbed_text == "cost is [REDACTED:term] today"


def test_empty_terms_are_ignored():
    """Blank entries in redact_terms must not match everywhere."""
    result = scrub("unchanged text", terms=["", ""])
    assert result.scrubbed_text == "unchanged text"
    assert not result.redactions


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("我的密钥是sk-abc123XYZ456def", "我的密钥是[REDACTED:credential]"),
        ("令牌ghp_abcdefghijklmnopqrstuvwxyz0123收好", "令牌[REDACTED:credential]收好"),
        ("钥匙AKIAABCDEFGHIJKLMNOP在这", "钥匙[REDACTED:credential]在这"),
        ("请用password:abc12345，然后重启", "请用[REDACTED:credential]，然后重启"),
        ("password:Abc！23secret 好", "[REDACTED:credential] 好"),
        ("password: （临时）hunter2", "[REDACTED:credential]"),
        ("邮箱alice@a.com-bob@b.com", "邮箱[REDACTED:email]"),
        ("邮箱paul@example.com", "邮箱[REDACTED:email]"),
        ("发给paul@example.com吧", "发给[REDACTED:email]吧"),
        ("手机13800138000", "手机[REDACTED:phone]"),
        ("电话13812345678,下午打", "电话[REDACTED:phone],下午打"),
        ("打+86 138 0013 8000找我", "打[REDACTED:phone]找我"),
        ("座机010-8888-6666转801", "座机[REDACTED:phone]转801"),
        ("座机0755-12345678。", "座机[REDACTED:phone]。"),
    ],
)
def test_secrets_written_against_chinese_text_are_redacted(text, expected):
    """Chinese characters next to a secret must not hide it from the rules."""
    assert scrub(text).scrubbed_text == expected


@pytest.mark.parametrize(
    "text",
    [
        "会议定在2026年10月14日09:30",
        "版本3.14.2发布了",
        "订单1234567890123已发货",
        "task-scheduler和desk-reference-manual",
    ],
)
def test_ordinary_chinese_and_hyphenated_text_is_left_alone(text):
    """The wider boundaries must not start eating normal notes."""
    assert scrub(text).scrubbed_text == text


def test_a_very_long_address_is_redacted_whole():
    """No length limit that would leave the front of a long local part behind."""
    assert scrub("a" * 200 + "@example.com").scrubbed_text == "[REDACTED:email]"


@pytest.mark.parametrize(
    "text",
    [
        "a." * 50_000,
        "ab-" * 33_000,
        "a@" + "a." * 50_000,
        "1 " * 50_000,
        "token:" * 16_000,
        "token:{{" * 12_000,
        "密码是" * 33_000,
        "token:“" * 14_000,
        "token: “a " * 11_000,
        "password = f(," * 7_000,
        "| password " * 9_000,
        "://a:b" * 17_000,
        "a://b:c@d " * 10_000,
        "://a:" + "b@" * 50_000,
        "eyJaaaaaaaa-" * 9_000,
        "eyJ" + "a." * 50_000,
        "glpat-" * 17_000,
        "ya29." * 20_000,
        "hooks.slack.com/services/" * 4_000,
        "-----BEGIN PGP PRIVATE KEY " * 4_000,
        "Authorization: Basic aaaa" * 4_000,
        "?token=a" * 13_000,
        '?password="a"' * 8_000,
        "138 0013 " * 11_000,
        "0755-1234 " * 10_000,
        "order 4155550132 " * 6_000,
        "电话1 " * 25_000,
        "+1 ()-" * 17_000,
        "sk-a-" * 20_000,
        "bearer aaaaaaaa " * 6_000,
        "passwords: many people " * 4_500,
    ],
    ids=[
        "dots", "hyphens", "long-domain", "digits", "keys", "templates", "labels", "curly",
        "curly-text", "calls", "cells", "url-ports", "urls", "url-ats", "jwt-headers", "jwt-parts",
        "gitlab", "google", "webhooks", "private-keys", "basic", "parameters", "quoted-parameters",
        "mobiles", "landlines", "orders", "phone-words", "plus", "sk-words", "bearer", "plurals",
    ],  # fmt: skip
)
def test_adversarial_input_finishes_quickly(text):
    """100 KB of address-like noise must not stall every search and capture."""
    started = time.perf_counter()
    scrub(text)
    assert time.perf_counter() - started < 1


def test_scrubbing_twice_changes_nothing():
    """Markers are never matched again."""
    once = scrub("password: hunter2, 邮箱a@b.com, 电话13800138000").scrubbed_text
    assert scrub(once).scrubbed_text == once


def test_capture_keeps_chinese_adjacent_secrets_out_of_body_and_file_name(tmp_path):
    """The note on disk and its name are both clean."""
    result = capture(
        Vault(tmp_path),
        "邮箱alice@corp.com,电话13812345678",
        "thought",
        now=datetime(2026, 10, 14, 6, 45, tzinfo=timezone.utc),
    )
    note = tmp_path / result.note_path
    for written in (note.name, note.read_text(encoding="utf-8")):
        assert "alice" not in written
        assert "13812345678" not in written


R = "[REDACTED:credential]"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("DB_PASSWORD=hunter2", R),
        ('DB_PASSWORD="two words 9" # prod', f"{R} # prod"),
        ("export AWS_SECRET_ACCESS_KEY=abcd/1234+x", f"export {R}"),
        ("OPENAI_API_KEY=abcd1234efgh", R),
        ('{"password": "correct horse battery staple"}', f"{{{R}}}"),
        ('"client_secret": "a8f3k2q9", "id": 7', f'{R}, "id": 7'),
        ("dbPassword: 'hunter2'", R),
        ("API Key: abcd1234", R),
        ("**password:** hunter2", R),
        ("https://h/?token=abcd1234fake", f"https://h/?{R}"),
        ("config: DB_PASSWORD=hunter2", f"config: {R}"),
        ("token: password: hunter2", f"token: {R}"),
        ("DB_PASSWORD=${P:-hunter2}", R),
        ('DB_PASSWORD="sk-abcdefgh1 two words"', R),
        ("password: hunter", R),
        ("password: hunter(2", R),
        ('password="abc"def', R),
        ("x-api-key: ab", R),
        ("api_key: abcdefgh", R),
        ('pwd = os.getenv("DB_PWD", "hunter2")', f'pwd = os.getenv("DB_PWD", {R})'),
        ('pwd = process.env.DB_PWD || "hunter2"', f"pwd = process.env.DB_PWD || {R}"),
        ('password: str = "hunter2"', f"password: str = {R}"),
        ("password: config.x9!", R),
        ('config["password"] = "hunter2"', f"config[{R}"),
        ("STRIPE_KEY=sk_live_abc123456789", R),
        ("JWT_SECRET=mysecretvalue", R),
        ("client_secret: JzBEzTVgPHjwqazeRai", R),
        ("password: |\n  hunter2", R),
        ("| password | hunter2 | prod |", f"| password | {R} | prod |"),
        ("| 密码 | abc12345 |", f"| 密码 | {R} |"),
        ("| password | hunter2", f"| password | {R}"),
        ("Password (prod): hunter2", R),
        ("密码（生产环境）：abc12345", R),
        ("密码是：abc12345", R),
        ("密码：abc12345。明天改", f"{R}。明天改"),
        ("密码是abc12345", R),
        ("密钥: k9x8-22aa", R),
        ('"密码": "abc12345"', R),
        # A password may itself be Chinese, bare or quoted.
        ("密码：我的狗叫旺财", R),
        ("密码：芝麻开门", R),
        ("密码：不要回头看", R),
        ("密码：和你在一起", R),
        ("密码：请联系管理员abc12345", R),
        ("密码：和上次一样hunter2", R),
        ("密码：'请联系管理员获取'", R),
        ("密码：我的中文口令123", R),
        ("密码：我的中文口令123。明天改", f"{R}。明天改"),
        ('密码："我的中文口令123"', R),
        ('"密码": "我的中文口令123"', R),
        ("DB_PASSWORD=我的中文口令123", R),
        ("DB_PASSWORD='我的中文口令123'", R),
        ("DB_PASSWORD=hunter中文123", R),
        ("密钥：我的中文密钥123", R),
        ("用client_secret:DsdwQVk*z登录", f"用{R}"),
        ("| 密码 | 我的中文口令123 |", f"| 密码 | {R} |"),
        # Plural and neighbouring key names hold secrets too.
        ("passwords: hunter2secret", R),
        ("api_keys: abc123secret99", R),
        ("credentials: abc123secret99", R),
        ("secrets: abc123secret99", R),
        ("authorization: abc123secret99", R),
        (
            "private_key: -----BEGIN PRIVATE KEY-----\nMIIfake\n-----END PRIVATE KEY-----",
            f"private_key: {R}",
        ),
    ],
)
def test_key_value_secrets_are_redacted(text, expected):
    """A key that names a secret takes its whole value with it."""
    result = scrub(text)
    assert result.scrubbed_text == expected
    assert categories(result) == {"credential": 1}


@pytest.mark.parametrize(
    "text",
    [
        "max_tokens=4096",
        "token_count: 409600",
        "Token: 100,000 per day",
        "token: the basic unit of text",
        "tokenization: see chapter 3",
        "tokens = text.split()",
        "secretary: Alice",
        "compass: north12",
        "next_page_token: null",
        "password: required",
        "api_key: str",
        "password: <your password>",
        "DB_PASSWORD=${DB_PASS}",
        'password = os.getenv("DB")',
        "token = self.token",
        "password: ********",
        f"password={R}",
        "password: ${{ secrets.DB_PASSWORD }}",
        "API_KEY=\nDEBUG=true",
        "API_KEY=your-api-key-here",
        "password = hash_password(raw)",
        'password = config.get("db", "password")',
        "token = get_token(user_id)",
        "token = params.token",
        "token: getUserToken",
        'token = data["access_token"]',
        "tokenizer.pad_token = tokenizer.eos_token",
        "Token: input/output",
        "token: word-level or character-level",
        "Secret: high-quality",
        "token_expires_at: 2026-01-01",
        "pass_rate = 0.95",
        "first_pass = tokenize(text)",
        "cost_per_token: $0.0002",
        "PRIMARY_KEY=user_id_12",
        "| password | username |",
        "| Token | Description |",
        "password (optional): leave blank",
        "密码：bcrypt加密",
        "密码：1Password",
        "密钥：RSA-2048",
        "私钥：~/.ssh/id_rsa",
        "密码：至少8位",
        "密码：6-20位",
        "密码是什么？",
        "密码为bcrypt存储",
        "密码：至少8位以上",
        # Notes about a password, not passwords.
        "密码：请联系管理员获取",
        "密码：和上次一样",
        "密码：不要写在笔记里",
        "密码：见1Password里的条目",
        "密码：每90天更换一次",
        "密码：至少包含一个大写字母",
        "密码：长度至少为8位",
        "密钥：每90天轮换一次",
        "令牌：有效期30分钟",
        "password: 请联系管理员获取",
        "token_counts: 409600",
        "password_rules: rotate monthly",
        "tokens: abc123secret99",
        "authorization: required",
    ],
)
def test_key_like_words_and_placeholders_are_kept(text):
    """Capture cannot be undone, so prose, code and placeholders must survive."""
    assert scrub(text).scrubbed_text == text


def fake(prefix, length, alphabet="aB3dE5fG7h"):
    """A made-up token. Built here so that secret scanners don't flag this file."""
    return prefix + (alphabet * (length // len(alphabet) + 1))[:length]


JWT = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0In0", fake("", 43)])


@pytest.mark.parametrize(
    "token",
    [
        JWT,
        JWT.rsplit(".", 1)[0],  # cut off before the signature
        ".".join(["eyJhbGciOiJkaXIifQ", "", fake("", 16), fake("", 80), fake("", 22)]),  # JWE
        fake("AIza", 35),
        fake("ya29.", 120),
        fake("ya29.c.", 120),
        fake("1//0", 60),
        fake("GOCSPX-", 28),
        fake("sk_live_", 24),
        fake("sk_test_", 99),
        fake("rk_live_", 24),
        fake("rk_test_", 24),
        fake("whsec_", 32),
        fake("whsec_", 30, "aB3/dE+5") + "==",
        fake("ASIA", 16, "ABCDEFG234"),
        fake("glpat-", 20),
        fake("glpat-", 27) + ".01.0z1a2b3c4",
        fake("gldt-", 20),
        fake("hf_", 34),
        fake("npm_", 36),
        fake("xapp-1-A0123456789-1234567890123-", 64, "0a1b2c3d4e"),
        fake("xoxe.xoxp-1-", 60)[5:],
        fake("hooks.slack.com/services/T00000000/B00000000/", 24),
        "sk-" + "ant-api03-" + fake("", 95),
    ],
)
def test_token_formats_are_redacted_without_a_key(token):
    """Whole token gone: alone, in prose, against Chinese text and in quotes."""
    for before, after in (
        ("", ""), ("use ", " today"), ("用", "登录"), ('"', '",'), ("(", ")."), ("see ", ". Then"),
    ):  # fmt: skip
        result = scrub(before + token + after)
        assert result.scrubbed_text == f"{before}{R}{after}"
        assert categories(result) == {"credential": 1}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("postgres://user:pw@host/db", f"postgres://{R}@host/db"),
        ("https://user:pw@example.com/x?a=1", f"https://{R}@example.com/x?a=1"),
        ("redis://:s3cret@cache:6379/0", f"redis://{R}@cache:6379/0"),
        ("mysql://u:p%40ss%3Aw@db/x", f"mysql://{R}@db/x"),
        # Unescaped "@", ":" and even "/" in the password.
        ("postgres://u:p@s:w@rd@db.example.com:5432/x", f"postgres://{R}@db.example.com:5432/x"),
        ("postgres://u:pa/ss?x#y@db.example.com/x", f"postgres://{R}@db.example.com/x"),
        ("postgres://u:12345!a@host/x", f"postgres://{R}@host/x"),
        ("smtp://me@a.com:pw@smtp.a.com:587", f"smtp://{R}@smtp.a.com:587"),
        ("mongodb+srv://u:p@h1:27017,h2:27017/db", f"mongodb+srv://{R}@h1:27017,h2:27017/db"),
        ("postgres://u:pw@/db?host=/run", f"postgres://{R}@/db?host=/run"),
        ("DATABASE_URL=postgres://u:pw@h/db", f"DATABASE_URL=postgres://{R}@h/db"),
        ("地址postgres://用户:密码1@host/db。", f"地址postgres://{R}@host/db。"),
        (f"https://x:{fake('ghp_', 36)}@github.com/o/r", f"https://{R}@github.com/o/r"),
        ("https://x-access-token:abc123@h/o/r", f"https://{R}@h/o/r"),
        ("Authorization: Basic dXNlcjpwYXNz", f"Authorization: {R}"),
        ("curl -H 'authorization: basic dXNlcjpwYXNz' x", f"curl -H 'authorization: {R}' x"),
        ("Proxy-Authorization: Basic zz9zz9zz9", f"Proxy-Authorization: {R}"),
        ("the header was Basic dXNlcjpwYXNz", f"the header was {R}"),
        ("https://h/?token=abcd1234&page=2", f"https://h/?{R}&page=2"),
        ("https://h/?page=2&api_key=abcd1234&user=x", f"https://h/?page=2&{R}&user=x"),
        ("https://h/?password=a&b", f"https://h/?{R}"),
        (
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQVY\n-----END PGP PRIVATE KEY BLOCK-----\nx",
            f"{R}\nx",
        ),
    ],
)
def test_url_logins_and_auth_headers_are_redacted(text, expected):
    """The login goes; scheme, host and later URL parameters stay readable."""
    result = scrub(text)
    assert result.scrubbed_text == expected
    assert categories(result) == {"credential": 1}
    assert scrub(expected).scrubbed_text == expected


def test_each_sensitive_url_parameter_is_redacted():
    """Neighbouring parameters are judged one by one."""
    text = "https://h/cb?access_token=abc123def456&client_secret=zz88yy77&state=1 ok"
    assert scrub(text).scrubbed_text == f"https://h/cb?{R}&{R}&state=1 ok"


@pytest.mark.parametrize(
    "text",
    [
        "http://localhost:8080/@user",
        "见http://localhost:8080，联系@paul",
        '{"url":"http://localhost:3000","by":"@paul"}',
        "http://localhost:${PORT}/@user and http://host:port/@user",
        "https://medium.com/@user/post:1@2",
        "http://[::1]:8080/a@b",
        "file://C:/Users/a@b",
        "postgres://user:${DB_PASS}@host/db",
        "postgres://user:<password>@host/db",
        "postgres://user:***@host/db",
        "postgres://{user}:{password}@{host}/db and mysql://%s:%s@%s/db",
        "basic knowledge of basic English",
        "Basic authentication",
        "eyJhbGciOiJIUzI1NiJ9 is only a header",
        "hf_hub_download and npm_config_registry and sk_test_helper",
        "https://hooks.slack.com/services/ is the prefix",
        fake("pk_live_", 24),  # publishable by design
        "-----BEGIN PGP PUBLIC KEY BLOCK-----",
    ],
)
def test_urls_and_prefixes_without_a_secret_are_kept(text):
    """Ports, paths, templates and words that only look like tokens survive."""
    assert scrub(text).scrubbed_text == text


PHONES = [
    "+1 415 555 0132", "+1 (415) 555-0132", "+14155550132", "14155550132", "1-800-555-0199",
    "(415) 555-0132", "4155550132", "415-555-0132", "415 555 0132", "415.555.0132",
    "+44 20 7946 0958", "+44 (0)20 7946 0958", "+44 7911 123456", "0044 20 7946 0958",
    "44 20 7946 0958", "020 7946 0958", "+33 6 12 34 56 78", "+91 98765 43210", "03-1234-5678",
    "13800138000", "138 0013 8000", "138-0013-8000", "13800 138000", "+86 138 0013 8000",
    "+8613800138000", "8613800138000", "010-8888-6666", "(010) 88886666", "0755-12345678",
    "0755 1234 5678", "+86-10-8888-6666", "400 123 4567", "400-800-1234",
    # Full-width digits, brackets and signs, and a non-breaking hyphen.
    "（010）８８８８６６６６", "１３８００１３８０００", "＋86 138 0013 8000", "415\u2011555\u20110132",
]  # fmt: skip


@pytest.mark.parametrize("phone", PHONES)
def test_phone_numbers_are_redacted_whole(phone):
    """Nothing of the number is left, whatever stands around it."""
    for before, after in (
        ("", ""), ("ring ", " now"), ("打", "找我"), ("（", "）１２３，"), ("in 2024 ", "."), ("1. ", ","),
    ):  # fmt: skip
        assert scrub(before + phone + after).scrubbed_text == f"{before}[REDACTED:phone]{after}"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Not phone-shaped, but the word in front says what it is.
        ("phone: 1234567890", "phone: [REDACTED:phone]"),
        ("电话是 123 456 7890", "电话是 [REDACTED:phone]"),
        ("座机：01088886666", "座机：[REDACTED:phone]"),
        ("to order call 4155550132", "to order call [REDACTED:phone]"),
        ("phone=4155550132", "phone=[REDACTED:phone]"),
        # A strong shape wins over an order word.
        ("订单 13800138000", "订单 [REDACTED:phone]"),
        ("4155550132 人事部", "[REDACTED:phone] 人事部"),
        ("13800138000/13900139000", "[REDACTED:phone]/[REDACTED:phone]"),
        ("4155550132-4155550133", "[REDACTED:phone]-[REDACTED:phone]"),
        # A marker is not a phone word.
        ("a 13800138000 1234567890", "a [REDACTED:phone] 1234567890"),
    ],
)
def test_words_near_a_number_help_to_judge_it(text, expected):
    """Ambiguous digits are judged by the text right before them."""
    assert scrub(text).scrubbed_text == expected
    assert scrub(expected).scrubbed_text == expected


@pytest.mark.parametrize(
    "text",
    [
        "created 1700000000 and 1700000000000",
        "时间戳1700000000，毫秒1700000000000",
        "from 2001-2003 2005",
        "a phone survey, 2001-2003 2005",
        "open 0930-1030 1400-1500",
        "layers 128 256 1024",
        "card 4000 0123 4567 8901",
        "order 4155550132 shipped",
        "订单号：4155550132",
        "ORD-4155550132",
        "https://example.com/status/4155550132?id=6155550132",
        "702-3456789-1234567",
        "https://doi.org/10.1145/3292500.3330701",
        "10.1000/4155550132",
        "ISBN 978-7-111-54493-7, 9787111544937, 0-306-40615-2",
        "ISBN 7535550132",
        "¥4155550132 or 4155550132.50 or 7888000000 or 4155550132 bytes",
        "139.69171234, 1500.1234567, 3.1415926535",
        "2026-10-14-0930-2024.md",
        "2026-10-14-0930-1234567890.md",
        "2026-10-14-0930-4155550132.md",
        "全角１２３（４）不变",
        "pip install sk-learn-contrib sk-learn-2024",
        "git clone git@github.com:org/repo.git",
        "git+ssh://git@github.com:org/repo.git@v1",
        "![[icon@2x.png]] and a/logo-dark@1.5x.webp",
        "the bearer of bad news",
        "bearer certificates, Bearer authentication.",
        "Bearer your_token_here",
        "passwords: many people reuse them",
        "passwords: never share them",
        "Passwords: don't reuse them",
    ],
)
def test_ordinary_text_that_looks_sensitive_is_kept(text):
    """Each of these was once destroyed in a captured note, or easily could be."""
    assert scrub(text).scrubbed_text == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("sk-proj-abcdefgh", R),
        ("sk-abcdefghijklmnop", R),
        ("Authorization: Bearer abcdefghijkl", f"Authorization: {R}"),
        ("bearer abcdefghijklmnopqrst", R),
        ("passwords: hunter", R),
        ("passwords: hunter for the db", f"{R} for the db"),
        ("passwords: never1 share", f"{R} share"),
        ("password: never share", f"{R} share"),
        ("git.user@github.com", "[REDACTED:email]"),
        ("me@2x.com", "[REDACTED:email]"),
    ],
)
def test_the_exceptions_stay_narrow(text, expected):
    """What keeps the text above must not let a neighbouring secret through."""
    assert scrub(text).scrubbed_text == expected


def test_markers_are_not_keys():
    """Scrubbing stored notes again must not eat the text after a marker."""
    for text in (f"{R}: see the vault", f"{R} => horse42", f"token={R}. Then", f'x "token: {R}"'):
        assert scrub(text).scrubbed_text == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("身份证 11010119900307451X", None),  # wrong check character, so just a number
        ("身份证110101199003074514保管好", "身份证[REDACTED:id_number]保管好"),
        ("身份证：１１０１０１１９９００３０７４５１４", "身份证：[REDACTED:id_number]"),
        ("card 4111 1111 1111 1111 exp 12/29", "card [REDACTED:id_number] exp 12/29"),
        ("4111111111111111", "[REDACTED:id_number]"),
        ("amex 3782 822463 10005", "amex [REDACTED:id_number]"),
        ("银行卡6222021234567890128", "银行卡[REDACTED:id_number]"),
        ("4111 1111 1111 1112", None),  # fails the Luhn check
        ("订单 4111111111111111", None),
        ("110101199013074518", None),  # month 13
        ("0.4111111111111111", None),
    ],
)
def test_id_and_card_numbers_need_a_valid_check_digit(text, expected):
    """The check digit tells an ID or card number from any other long number."""
    assert scrub(text).scrubbed_text == (expected or text)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("密码：\nhunter2x\n后面", "[REDACTED:credential]\n后面"),
        ("密码:\n1234567890", "[REDACTED:credential]"),
        ("password：\nhunter2x", "[REDACTED:credential]"),
        ("DB_PASSWORD:\nhunter2", "[REDACTED:credential]"),
        ("密码：\n今天天气很好", None),
        ("密码：\n1. 不要重复使用", None),
        ("密码：\n[[Security 101]]", None),
        ("密码：\n#tag2026", None),
        ("密码：\nhttps://example.com/a1", None),
        ("密码：\n\nchapter2", None),  # a blank line ends the label's reach
        ("密码：\nbitwarden", None),
    ],
)
def test_password_alone_on_the_line_after_its_label(text, expected):
    """One word with a digit under "密码：" is the password; prose, links and tags are not."""
    assert scrub(text).scrubbed_text == (expected or text)


@pytest.mark.parametrize(
    "unit", ["4111 ", "41111111", "密码：\n", "密码：\na1", "110101199003", "3782 822463 "]
)
def test_id_numbers_and_next_line_values_stay_fast(unit):
    """100 KB built to make these patterns backtrack finishes in under a second."""
    text = unit * (100_000 // len(unit))
    started = time.perf_counter()
    scrub(text)
    assert time.perf_counter() - started < 1


X = "hunter2Xq9"


@pytest.mark.parametrize(
    "text",
    [
        "| user | password |\n|---|---|\n| bob | X |",
        "| 用户 | WiFi 密码（新） |\n| :-- | --: |\n| bob | X |\n| amy | `X` |",
        "| site | **Password** |\n|---|---|\n| a | X (old) |",
        "user | password\n--- | ---\nbob | X",
        "> | user | Password (prod) |\n> |---|---|\n> | bob | X |",
        "| API key | owner |\n|---|---|\n| X | bob |",
        "| name | value |\n|---|---|\n| STRIPE_KEY | X |",
        "| wifi 密码 | X |",
        "| 密码： | X |",
    ],
)
def test_table_cells_under_or_beside_a_password_label(text):
    """Only the cell goes: the header, the rule and the other cells stay."""
    assert scrub(text.replace("X", X)).scrubbed_text == text.replace("X", R)


@pytest.mark.parametrize(
    "text",
    [
        "| user | password | changed |\n|---|---|---|\n| bob | ask Bob | 2026-10-14 |",
        "| user | password |\n|---|---|\n| bob | ${DB_PASS} |\n| amy | 每90天更换 |",
        "| key | action |\n|---|---|\n| Ctrl+Shift+4 | screenshot |",
        "| key | value |\n|---|---|\n| user_id2 | 42 |",
        "| SHORTCUT KEY | does |\n|---|---|\n| Alt+F4 | closes |",
        "| 密码长度 | 说明 |\n|---|---|\n| 123456 | 太短 |",
        "| password |\n|---|\n| 2026-10-14 |\n\n| code |\n|---|\n| room101b |",
    ],
)
def test_tables_without_a_password_are_kept(text):
    """Placeholders, dates, prose and columns about other keys are not secrets."""
    assert scrub(text).scrubbed_text == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Password:\n- X", "Password:\n- R"),
        ("Password:\n```\nX\n```", "Password:\n```\nR\n```"),
        ("Password:\n\n```text\nX\n```\nroom101b", "Password:\n\n```text\nR\n```\nroom101b"),
        ("Password:\n> X", "Password:\n> R"),
        ("passwords:\n  - X\n  - X", "passwords:\n  - R\n  - R"),
        ("密码：\n- wifi: X\n- 微信：X", "密码：\n- wifi: R\n- 微信：R"),
        ("**密码：**\nX", "**密码：**\nR"),
        ("## 密码\nX", "## 密码\nR"),
        ("## WiFi password\n\nX", "## WiFi password\n\nR"),
        ("token:\nX", "R"),
        ("*Password:* X", "R"),
        ("_Password:_ X", "R"),
        ("<b>Password:</b> X", "<b>Password:</b> R"),
        ("password: - X", "R"),
        # Invisible characters and Windows line endings.
        ("password:\u200b X", "R"),
        ("pass\u200bword: X", "R"),
        ("密\u200d码\u200c：\u200dX", "R"),
        ("密码：\r\nX\r\nend", "R\nend"),
        ("密码：\r\n- X\r\nend", "密码：\n- R\nend"),
    ],
)
def test_signs_between_label_and_value_do_not_hide_the_value(text, expected):
    """The marker replaces the password, never just the "-" or "**" before it."""
    assert scrub(text.replace("X", X)).scrubbed_text == expected.replace("R", R)


def test_text_without_secrets_is_returned_byte_for_byte():
    """Line endings and zero-width characters change only when something is redacted."""
    text = "\ufeffa\r\nb\u200b\rc 👩\u200d💻"
    assert scrub(text).scrubbed_text == text
    assert scrub(f"password={X} 👩\u200d💻").scrubbed_text == f"{R} 👩\u200d💻"


@pytest.mark.parametrize(
    "text",
    [
        "密码1：X", "Password 1: X", "密码改成X", "新密码设为X。", "密码就是X", "密码如下：X",
        "密码 X", "密码X", "密码 -> X", "password -> X", "pw: X", "pass: X", '{"pass":"X"}',
        "Password for wifi: X", "wifi password is X", "The password for guests is X.",
        "password was changed to X", "token是X", "令牌改为X", "api key is X", "密码是 `X`",
        "Password - X", "密码—X", "密码「X」",
    ],
)  # fmt: skip
def test_everyday_ways_to_write_a_password(text):
    """The value goes, and the sentence around it does not leak it."""
    result = scrub(text.replace("X", X)).scrubbed_text
    assert R in result
    assert "hunter2" not in result and "Xq9" not in result


@pytest.mark.parametrize(
    "text",
    [
        "密码 需要至少8位", "mountain pass: 2400m", "boarding pass: A12B34", "pass: 3 fail: 1",
        "Password for wifi: ask Bob", "the password is important", "密码改成更长的",
        "密码 100000次尝试", "password is 8-20 characters", "password -> see [[Accounts2]]",
        "password - 2026-10-14", "Token - 1.2.3 released",
        "Password:\n- at least 12 characters\n- one symbol", "## 密码\n每90天更换一次",
        "密码：\nUsername: bob1234", "words like `token:`, `password:`, and `secret:` too",
        '"password": {"type": "string", "minLength": 8}', "password=password)",
        # Token words often introduce a definition.
        "令牌：访问凭证，OAuth 里最常见。", "token：模型处理文本的最小单位，LLM 按 token 计费。",
        '{bos_token: "<|begin_of_text|>"}',
    ],
)  # fmt: skip
def test_prose_about_passwords_is_kept(text):
    """The looser labels need a value that has the shape of a password."""
    assert scrub(text).scrubbed_text == text


@pytest.mark.parametrize(
    "text", ["password={}", "密码：{}，好", "password is {} x", "## 密码\n{}", "| 密码 | {} |"]
)
def test_a_long_password_leaves_no_tail(text):
    """Values are judged by their first 500 characters but removed whole."""
    assert "a1a1" not in scrub(text.format("a1" * 2_000)).scrubbed_text


@pytest.mark.parametrize(
    "unit",
    [
        "password:/home/u,", "{password:config[a]},", "password: ", "| 密码 ", "|---|\n",
        "密码：\n- ", "\u200c", "password for a ", "password -> ", "<b>password:</b> ",
        "WIFI:", "WIFI:;", pytest.param("Cookie: " + "session" * 28_000, id="cookie"),
    ],
)  # fmt: skip
def test_long_notes_full_of_labels_stay_fast(unit):
    """200 KB of hostile text; the first unit used to take a minute."""
    text = unit * (200_000 // len(unit))
    started = time.perf_counter()
    scrub(text)
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("张三_13800138000.md", "张三_[REDACTED:phone].md"),
        ("13800138000_张三", "[REDACTED:phone]_张三"),
        ("IMG_13800138000_x.jpg", "IMG_[REDACTED:phone]_x.jpg"),
        ("Bob_4155550132.md", "Bob_[REDACTED:phone].md"),
        ("身份证_110101199003074514.jpg", "身份证_[REDACTED:id_number].jpg"),
        ("4111111111111111_visa", "[REDACTED:id_number]_visa"),
        ("发给张三@qq.com吧", "发给[REDACTED:email]吧"),
        ("?to=bob%40acme.com&x=1", "?to=[REDACTED:email]&x=1"),
        ("ssh pi@example.com", "ssh [REDACTED:email]"),
        # Dotted formats.
        ("010.8888.6666", "[REDACTED:phone]"),
        ("138.0013.8000", "[REDACTED:phone]"),
        ("415.555.0132", "[REDACTED:phone]"),
        # The exceptions below stop at real numbers.
        ("1/05 13800138000 张三", "1/05 [REDACTED:phone] 张三"),
        ("05 1234 5678", "[REDACTED:phone]"),
        ("我的手机号 415 555 0132", "我的手机号 [REDACTED:phone]"),
        ("建国路12号 4155550132", "建国路12号 [REDACTED:phone]"),
        ("微信号 4155550132", "微信号 [REDACTED:phone]"),
        ("Hospital-212-580-1000", "Hospital-[REDACTED:phone]"),
    ],
)
def test_personal_data_in_file_names_and_urls(text, expected):
    """An underscore or a Chinese name next to a number or address does not hide it."""
    assert scrub(text).scrubbed_text == expected


@pytest.mark.parametrize(
    "text",
    [
        # A date and clock times.
        "2026-01-05 0930-1130", "2026/01/05 0930-1130 主日学", "1/05 0930-1130 小组查经",
        "12/07 1400-1530 牙医", "Jan 05 2027 1340 flight to Tokyo",
        # Numbers with another name, limits and lists of round numbers.
        "Meeting ID: 234 567 8901", "会议号 512 345 6789", "确认号 4155550199",
        "Booking reference: 2345678901", "退货单 7712345678", "INT_MAX 2147483647",
        "存款 2223334445 日元", "layers 512 640 1024", "Track: 400 800 1600",
        "compared-plans-199-299-1299", "notes-1-300-400-5000", "x_4155550132_y",
        # An "@" that is no address of a person.
        "ssh pi@raspberrypi.local", "@gargron@mastodon.social", "q@k.transpose(-2, -1)",
    ],
)  # fmt: skip
def test_a_week_of_ordinary_notes_is_kept(text):
    """Lines that a trial week of notes lost by mistake."""
    assert scrub(text).scrubbed_text == text


@pytest.mark.parametrize("value", ["R7=GJAGPeHx", "x=R7GJAG", "abC7GJAG"])
def test_password_cell_that_looks_like_an_assignment(value):
    """In a password column, "R7=..." is a password, not code."""
    assert value not in scrub(f"| password | {value} |").scrubbed_text
    assert value not in scrub(f"| Site | Password |\n|---|---|\n| a | {value} |").scrubbed_text


@pytest.mark.parametrize(
    "text",
    ["财富密码：定投指数基金", "幸福的密码：每天感恩，运动。", "摩斯密码：短音是点，长音是划", "绕口令：吃葡萄不吐葡萄皮"],
)
def test_figures_of_speech_with_the_word_password_are_kept(text):
    """"The password to wealth" is a common phrase, and capture can't be undone."""
    assert scrub(text).scrubbed_text == text


@pytest.mark.parametrize(
    "text", ["健康密码：abc12345", "财富密码：我的口令 abc12345", "健康APP密码：芝麻开门芝麻", "口令：天王盖地虎"]
)
def test_a_real_password_label_next_to_such_a_phrase_still_counts(text):
    """The phrase alone is no excuse once something typed follows."""
    assert "[REDACTED:credential]" in scrub(text).scrubbed_text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # More providers whose token shape names itself.
        ("bot 123456789:" + fake("AAE", 32) + " end", "bot [REDACTED:credential] end"),
        (fake("SG.", 22) + "." + fake("", 43), "[REDACTED:credential]"),
        (fake("lin_api_", 32), "[REDACTED:credential]"),
        (fake("sbp_", 40), "[REDACTED:credential]"),
        ("shpat_" + "0123456789abcdef" * 2, "[REDACTED:credential]"),
        ("SK" + "0123456789abcdef" * 2, "[REDACTED:credential]"),
        (
            "https://discord.com/api/webhooks/123456789012345678/" + fake("", 40),
            "https://[REDACTED:credential]",
        ),
        ("AGE-SECRET-KEY-1" + "Q" * 58, "[REDACTED:credential]"),
        # Full-width letters are the same label or token to a reader.
        ("ｐａｓｓｗｏｒｄ：ｈｕｎｔｅｒ２Ｘｑ９", "[REDACTED:credential]"),
        ("ｓｋ－" + fake("", 16), "[REDACTED:credential]"),
        # Headers: the scheme or the cookie name says what the value is.
        ("Authorization: Token abcdefgh12345678", "Authorization: Token [REDACTED:credential]"),
        ("Authorization: ApiKey abcdefgh12345678", "Authorization: ApiKey [REDACTED:credential]"),
        (
            'Authorization: Digest username="bob", response="0123456789abcdef0123"',
            'Authorization: Digest username="bob", response="[REDACTED:credential]"',
        ),
        (
            "Cookie: theme=dark; sessionid=abcdefgh12345678; lang=en",
            "Cookie: theme=dark; sessionid=[REDACTED:credential]; lang=en",
        ),
        (
            "Set-Cookie: connect.sid=abcdefgh12345678; HttpOnly",
            "Set-Cookie: connect.sid=[REDACTED:credential]; HttpOnly",
        ),
        # Command lines and QR codes name their secret too.
        ("tool --password hunter2Xq9 --verbose", "tool --password [REDACTED:credential] --verbose"),
        ("tool --token=abcdefgh12345678", "tool --token=[REDACTED:credential]"),
        (
            "curl -u admin:hunter2Xq9 https://example.com",
            "curl -u admin:[REDACTED:credential] https://example.com",
        ),
        ("sshpass -p hunter2Xq9 ssh host", "sshpass -p [REDACTED:credential] ssh host"),
        ("WIFI:T:WPA;S:Home;P:hunter2Xq9;;", "WIFI:T:WPA;S:Home;P:[REDACTED:credential];;"),
        (
            "machine example.com login bob password hunter2Xq9",
            "machine example.com login bob password [REDACTED:credential]",
        ),
        # One-time and recovery codes are plain digits under a strong label.
        ("verification code: 123456", "[REDACTED:credential]"),
        ("验证码：123456", "[REDACTED:credential]"),
        ("验证码是123456", "验证码是[REDACTED:credential]"),
        ("otp: 123456", "[REDACTED:credential]"),
        ("backup code: abcd1234efgh", "[REDACTED:credential]"),
        ("PIN: 1234", "[REDACTED:credential]"),
        ("wifi_passcode: sunflower", "[REDACTED:credential]"),
        # An IBAN carries its own check digits, like a card number.
        ("IBAN DE89370400440532013000 end", "IBAN [REDACTED:id_number] end"),
        ("DE89 3704 0044 0532 0130 00", "[REDACTED:id_number]"),
        ("GB29 NWBK 6016 1331 9268 19", "[REDACTED:id_number]"),
    ],
)  # fmt: skip
def test_more_secret_shapes_are_redacted(text, expected):
    """Formats and surroundings that used to pass through are caught."""
    assert scrub(text).scrubbed_text == expected
    assert scrub(expected).scrubbed_text == expected


@pytest.mark.parametrize(
    "text",
    [
        "Cookie: theme=dark; lang=en",
        "Cookie: consider=darkmode",
        "tool --password --verbose",
        "sudo -u admin ls",
        "验证码：请勿告诉他人",
        "pin: 12",
        "bowling pin: strike",
        "passcode: sunflower",
        "code: 123456",
        "DE89370400440532013001",  # check digits wrong
        "XX89 3704 0044 0532 0130 00",  # no such country
        "order DE89 3704 0044",
    ],
)
def test_lookalikes_of_the_new_shapes_are_kept(text):
    """The new rules still need their evidence."""
    assert scrub(text).scrubbed_text == text


@pytest.mark.parametrize(
    "text",
    [
        "Use --token to authenticate.", "The --password flag is required",
        "run it with --password or --token", "--api-key is deprecated", "登录用 --token 参数",
        "Authorization: Token based auth", "Authorization: token required",
    ],
)  # fmt: skip
def test_prose_about_a_flag_or_header_is_kept(text):
    """Notes about tools name these all the time; a plain word is not the value."""
    assert scrub(text).scrubbed_text == text


@pytest.mark.parametrize(
    "text",
    ["tool --password=sunflower", 'tool --password "sunflower"', "tool --password Sunflower7"],
)
def test_a_flag_value_that_is_plainly_a_value_is_redacted(text):
    """An equals sign, quotes or a digit leave no doubt that this is the value."""
    assert "unflower" not in scrub(text).scrubbed_text
