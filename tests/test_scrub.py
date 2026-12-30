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
    ["a." * 50_000, "ab-" * 33_000, "a@" + "a." * 50_000, "1 " * 50_000],
    ids=["dots", "hyphens", "long-domain", "digits"],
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
