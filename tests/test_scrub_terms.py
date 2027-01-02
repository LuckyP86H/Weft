"""The owner's own words: ``redact_terms``, however they are written."""

import time

import pytest

from weft.scrub import scrub


def test_configured_terms_are_redacted_case_insensitively():
    """User-configured terms are matched literally, ignoring case."""
    result = scrub("Acme Corp rollout, acme corp budget", terms=["Acme Corp"])
    assert result.scrubbed_text == "[REDACTED:term] rollout, [REDACTED:term] budget"
    assert [(r.category, r.count) for r in result.redactions] == [("term", 2)]


def test_longer_terms_win_over_shorter_ones():
    """A term that contains another term is redacted as one span."""
    result = scrub("Project Falcon Core", terms=["Falcon", "Project Falcon"])
    assert result.scrubbed_text == "[REDACTED:term] Core"
    assert [(r.category, r.count) for r in result.redactions] == [("term", 1)]


def test_terms_are_escaped_not_treated_as_regex():
    """A term with regex metacharacters is matched literally."""
    result = scrub("cost is a+b today", terms=["a+b"])
    assert result.scrubbed_text == "cost is [REDACTED:term] today"


@pytest.mark.parametrize(
    ("term", "text", "expected"),
    [
        ("Project Falcon", "project-falcon, PROJECT_FALCON", "*, *"),
        ("Project Falcon", "ProjectFalcon and Project%20Falcon", "* and *"),
        ("project-falcon", "Project\n  Falcon ships", "* ships"),
        ("Project Falcon", "the project: Falcon", "the project: Falcon"),  # not the term
        ("Acme", "acme_prod, AcmeCorp, acme.com", "*_prod, *Corp, *.com"),
        ("AI", "AI said: OpenAI, ai-tools, 用AI写", "* said: OpenAI, *-tools, 用*写"),
        ("星火计划", "关于星火计划的进展", "关于*的进展"),
        ("星火 计划", "星火计划", "*"),
        ("caf\u00e9", "Cafe\u0301 and CAF\u00c9", "* and *"),
        ("Ａcme", "acme and ＡＣＭＥ", "* and *"),
        ("email", "email bob@example.com", "* [REDACTED:email]"),  # markers stay whole
        ("redacted", "[REDACTED:phone]", "[REDACTED:phone]"),
        ("--", "a -- b", "a -- b"),
    ],
)
def test_a_term_is_found_however_it_is_written(term, text, expected):
    """A codename turns up in branch names, tags, links and broken lines too."""
    once = scrub(text, [term]).scrubbed_text
    assert once == expected.replace("*", "[REDACTED:term]")
    assert scrub(once, [term]).scrubbed_text == once


def test_many_terms_stay_fast():
    """200 terms over 100 KB of text that nearly matches them."""
    terms = [f"Project Falcon {i}" for i in range(200)]
    started = time.perf_counter()
    scrub("project falcon " * 7_000, terms)
    scrub("project" + " " * 100_000, terms)
    assert time.perf_counter() - started < 2


def test_empty_terms_are_ignored():
    """Blank entries in redact_terms must not match everywhere."""
    result = scrub("unchanged text", terms=["", ""])
    assert result.scrubbed_text == "unchanged text"
    assert not result.redactions


@pytest.mark.parametrize(
    ("term", "text"),
    [
        ("Project Falcon", "Project.Falcon and Project+Falcon"),
        ("résumé", "re\u0301sumé and résumé"),  # mixed NFC/NFD letters
        ("AI", "AIs everywhere"),  # plural of a short term
        ("Falcon", "Fal\u2063con"),  # invisible separator
    ],
)
def test_more_spellings_of_a_term(term, text):
    """Dots, pluses, mixed accents, plurals and invisibles still name it."""
    result = scrub(text, [term])
    assert result.redactions
    assert "alcon" not in result.scrubbed_text
    assert "AIs" not in result.scrubbed_text


def test_emoji_survive_a_redaction():
    """The same invisible characters that can split a word hold an emoji together."""
    emoji = "❤\ufe0f ☀\ufe0f 1\ufe0f\u20e3 👨\u200d👩\u200d👧"
    assert scrub(f"{emoji} Fal\ufe0fcon", ["Falcon"]).scrubbed_text == f"{emoji} [REDACTED:term]"
