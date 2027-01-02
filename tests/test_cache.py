"""The cache may make a call faster. It must never change what the call answers."""

# pylint: disable=redefined-outer-name

import os
import time
from pathlib import Path

import pytest

from weft import cache, reading
from weft.cache import ScrubbedNotes
from weft.links import suggest_links
from weft.search import search
from weft.vault import Vault


@pytest.fixture
def scrubbed(monkeypatch):
    """A fresh cache that keeps new files at once, and a log of what gets scrubbed."""
    log = []
    real = reading.scrub

    def spy(text, terms):
        log.append(text)
        return real(text, terms)

    monkeypatch.setattr(cache, "SETTLE_NS", 0)
    monkeypatch.setattr(reading, "_CACHE", ScrubbedNotes())
    monkeypatch.setattr(reading, "scrub", spy)
    return log


@pytest.fixture
def vault(tmp_path):
    """Two notes, one with a fake secret."""
    (tmp_path / "a.md").write_text("falcon password: hunter2canary")
    (tmp_path / "b.md").write_text("falcon eagle")
    return Vault(tmp_path)


def _texts(vault):
    return {path.name: text for path, text in reading.read_notes(vault)}


def test_an_unchanged_note_is_scrubbed_once(vault, scrubbed):
    """Across searches, links and reads alike. And what is kept is scrubbed."""
    first = search(vault, "falcon")
    done = scrubbed.count("falcon eagle")
    assert search(vault, "falcon") == first
    suggest_links(vault, text="falcon")
    reading.read_note(vault, "b")
    assert done == scrubbed.count("falcon eagle") == 1
    assert not search(vault, "hunter2canary")


def _rewrite(path: Path):
    path.write_text("osprey eagle")


def _rewrite_keeping_the_time(path: Path):
    before = path.stat()
    path.write_text("osprey eagle")  # the same length too
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))


def _replace_keeping_the_time(path: Path):
    before = path.stat()
    other = path.with_suffix(".tmp")
    other.write_text("osprey eagle")
    os.utime(other, ns=(before.st_atime_ns, before.st_mtime_ns))
    os.replace(other, path)


@pytest.mark.skipif(os.name == "nt", reason="Windows has no change time to go by")
@pytest.mark.parametrize("edit", [_rewrite, _rewrite_keeping_the_time, _replace_keeping_the_time])
def test_an_edit_is_seen_at_once(vault, scrubbed, edit):
    """Also when a sync tool puts the old modification time back."""
    assert _texts(vault)["b.md"] == "falcon eagle"
    time.sleep(0.02)  # longer than one tick of the file system's clock
    edit(vault.root / "b.md")
    assert _texts(vault)["b.md"] == "osprey eagle"
    assert scrubbed


def test_a_deleted_or_linked_note_is_gone(vault, scrubbed, tmp_path_factory):
    """The kept text is not an answer once the file isn't one."""
    _texts(vault)
    (vault.root / "a.md").unlink()
    assert list(_texts(vault)) == ["b.md"]
    outside = tmp_path_factory.mktemp("outside") / "x.md"
    outside.write_text("outside")
    (vault.root / "b.md").unlink()
    try:
        (vault.root / "b.md").symlink_to(outside)
    except OSError:
        pytest.skip("no symlinks here")
    assert not _texts(vault)
    assert scrubbed


def test_a_note_changed_just_now_is_not_kept(vault, scrubbed, monkeypatch):
    """A second edit in the same tick would be invisible, so it is read again."""
    monkeypatch.setattr(cache, "SETTLE_NS", 60 * 10**9)
    _texts(vault)
    _texts(vault)
    assert scrubbed.count("falcon eagle") == 2


def test_a_full_cache_still_answers(vault, scrubbed, monkeypatch):
    """Notes that don't fit are scrubbed each time, and room is given back."""
    kept = ScrubbedNotes(max_chars=len("falcon eagle"))
    monkeypatch.setattr(reading, "_CACHE", kept)
    (vault.root / "a.md").write_text("falcon kestrel, a longer one")
    for _ in range(2):
        assert _texts(vault) == {"a.md": "falcon kestrel, a longer one", "b.md": "falcon eagle"}
    assert scrubbed.count("falcon eagle") == 1
    assert scrubbed.count("falcon kestrel, a longer one") == 2
    (vault.root / "b.md").unlink()
    (vault.root / "c.md").write_text("falcon raven")
    _texts(vault)
    _texts(vault)
    assert scrubbed.count("falcon raven") == 1


def test_text_scrubbed_with_other_terms_is_not_reused(vault, scrubbed):
    """A word added to redact_terms must not come back from memory."""
    assert _texts(vault)["b.md"] == "falcon eagle"
    stricter = Vault(vault.root, redact_terms=["eagle"])
    assert _texts(stricter)["b.md"] == "falcon [REDACTED:term]"
    assert _texts(vault)["b.md"] == "falcon eagle"
    assert scrubbed


@pytest.mark.parametrize("limit", [{"max_chars": 80}, {"max_entries": 8}])
def test_a_vault_that_does_not_fit_still_gains(tmp_path, scrubbed, monkeypatch, limit):
    """Making room for the last notes would push out the ones the next search starts with."""
    monkeypatch.setattr(reading, "_CACHE", ScrubbedNotes(**limit))
    for i in range(10):
        (tmp_path / f"{i}.md").write_text(f"falcon {i:03}")  # 10 characters
    vault = Vault(tmp_path)
    _texts(vault)
    scrubbed.clear()
    _texts(vault)
    assert len([text for text in scrubbed if text.startswith("falcon")]) == 2
