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
    ],
    ids=[
        "dots", "hyphens", "long-domain", "digits", "keys", "templates", "labels", "curly",
        "curly-text", "calls", "cells",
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
        ("| password | hunter2 | prod |", f"| {R} | prod |"),
        ("| 密码 | abc12345 |", f"| {R} |"),
        ("| password | hunter2", f"| {R}"),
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
        ("| 密码 | 我的中文口令123 |", f"| {R} |"),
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
        "DB_PASSWORD:\nhunter2",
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
