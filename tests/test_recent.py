"""Which notes are recent, by what date, and how captures are counted."""

import os
from datetime import datetime, timedelta, timezone

import pytest

from weft import reading
from weft.capture import NoteMeta, capture
from weft.recent import CaptureCounts, count_captures, frontmatter_fields, recent_notes
from weft.vault import Vault

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)


def _put(root, name, text, days_ago=0.0):
    path = root / name
    path.write_text(text, encoding="utf-8")
    at = (NOW - timedelta(days=days_ago)).timestamp()
    os.utime(path, (at, at))


def test_newest_first_by_created_then_by_file_time(tmp_path):
    """The created field wins over the file's time, which a sync or an edit moves."""
    _put(tmp_path, "edited.md", "---\ncreated: 2026-10-01\n---\nold, edited today")
    _put(tmp_path, "day.md", '---\ntitle: "A \\"day\\""\ncreated: 2026-12-29\n---\nx')
    _put(tmp_path, "time.md", "---\ncreated: 2026-12-30T23:00:00+00:00\nsource_type: book\n---\n")
    _put(tmp_path, "plain.md", "no fields", days_ago=0.1)
    _put(tmp_path, "broken.md", "---\ncreated: {{date}}\n---\nunfilled template", days_ago=3)
    _put(tmp_path, "old.md", "no fields", days_ago=30)
    _put(tmp_path, "eve@acme.com.md", "withheld")
    found = recent_notes(Vault(tmp_path), now=NOW)
    assert [(note.path, note.dated_by) for note in found] == [
        ("plain.md", "modified"),
        ("time.md", "created"),
        ("day.md", "created"),
        ("broken.md", "modified"),
    ]
    assert [note.title for note in found] == ["plain", "time", 'A "day"', "broken"]
    assert [note.source_type for note in found] == [None, "book", None, None]
    assert len(recent_notes(Vault(tmp_path), now=NOW, limit=2)) == 2
    assert len(recent_notes(Vault(tmp_path), now=NOW, days=100)) == 6


@pytest.mark.parametrize(
    ("text", "fields"),
    [
        ("no frontmatter\ntitle: x", {}),
        ("---\ntitle: a: b\ntags:\n  - t\nempty:\n---\nbody: no", {"title": "a: b"}),
        (
            '---\na: \'x\'\nb: "\\u00e9"\nc: "bad \\q"\n---\n',
            {"a": "x", "b": "é", "c": "bad \\q"},
        ),
        ("---\r\ntitle: x\r\n---\r\n", {"title": "x"}),
    ],
)
def test_frontmatter_fields(text, fields):
    """One-line fields only, and only from the top block."""
    assert frontmatter_fields(text) == fields


def test_captures_are_counted_as_the_dogfood_guide_asks(tmp_path):
    """Notes, days and Chinese notes, and only notes that weft_capture wrote."""
    vault = Vault(tmp_path)
    for day, text in ((1, "first"), (1, "第二条"), (2, "third"), (4, "第四条")):
        capture(vault, text, "thought", now=NOW + timedelta(days=day), meta=NoteMeta())
    _put(tmp_path, "mine.md", "---\ncreated: 2026-12-30\nsource_type: book\n---\n我的")
    assert count_captures(vault) == CaptureCounts(notes=4, days=3, in_chinese=2)


def test_an_escaped_title_is_scrubbed_after_unquoting(tmp_path):
    """``"\\u0046alcon"`` must not decode back into the term it hides."""
    _put(
        tmp_path,
        "x.md",
        '---\ntitle: "Project \\u0046alcon"\ncreated: 2026-12-31\n'
        'source_type: "bob\\u0040example.com"\n---\nbody',
    )
    found = recent_notes(Vault(tmp_path, redact_terms=["Project Falcon"]), now=NOW)
    assert found[0].title == "[REDACTED:term]"
    assert "example.com" not in (found[0].source_type or "")


def test_created_wins_over_a_preserved_old_file_time(tmp_path):
    """A restored note keeps its old mtime; its created date still counts."""
    _put(tmp_path, "x.md", "---\ncreated: 2026-12-31\n---\nbody", days_ago=90)
    _put(tmp_path, "future.md", "---\ncreated: 2999-01-01\n---\nbody")
    found = recent_notes(Vault(tmp_path), now=NOW)
    assert [note.path for note in found] == ["x.md"]


@pytest.mark.parametrize(
    "created", ["2026-12-31", "20261231", "2026-W53-4", "2026-12-31T23:30-05:00"]
)
def test_any_iso_date_is_found_in_a_file_with_an_old_time(tmp_path, created):
    """Old files are only searched for the months of the period, in every form of one."""
    _put(tmp_path, "x.md", f"---\ncreated: {created}\n---\nbody", days_ago=90)
    assert [note.path for note in recent_notes(Vault(tmp_path), now=NOW)] == ["x.md"]


def test_old_notes_are_not_scrubbed(tmp_path, monkeypatch):
    """In a big vault that is the difference between seconds and none."""
    for i in range(5):
        _put(tmp_path, f"old {i}.md", "---\ncreated: 2026-01-02\n---\nbody", days_ago=90)
    _put(tmp_path, "new.md", "body")
    seen = []
    real = reading.scrub
    monkeypatch.setattr(
        reading, "scrub", lambda text, terms: seen.append(text) or real(text, terms)
    )
    assert len(recent_notes(Vault(tmp_path), now=NOW)) == 1
    assert not any("2026-01-02" in text for text in seen)
