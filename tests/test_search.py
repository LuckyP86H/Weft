"""Full-text search: ranking, snippets and limits, with no MCP involved."""

# pylint: disable=redefined-outer-name
# Test parameters deliberately reuse the fixture's name: that is how pytest
# injects fixtures. Pylint reads it as shadowing; it isn't.

import pytest

from weft import reading
from weft.scrub import scrub
from weft.search import SNIPPET_MAX_CHARS, query_terms, score_text, search, snippet_for
from weft.vault import Vault


@pytest.fixture
def search_vault(vault_dir):
    """The shared fake vault plus a few notes with known term counts."""
    (vault_dir / "notes" / "crdt.md").write_text(
        "# CRDTs\n\nConflict-free replicated data types (CRDT).\nA CRDT merges without locks.\n"
    )
    (vault_dir / "inbox" / "mcp.md").write_text(
        "Deterministic MCP tools beat clever prompts.\nMCP over stdio.\n"
    )
    (vault_dir / "notes" / "both.md").write_text("CRDT notes for an MCP server.\n")
    (vault_dir / ".obsidian" / "hidden.md").write_text("crdt crdt crdt crdt")
    return Vault(vault_dir)


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("CRDT", ["crdt"]),
        ("  mcp   CRDT ", ["mcp", "crdt"]),
        ("mcp MCP mcp", ["mcp"]),
        ("", []),
        ("   ", []),
    ],
)
def test_query_terms(query, expected):
    """Terms are lowercased, deduplicated and kept in query order."""
    assert query_terms(query) == expected


@pytest.mark.parametrize(
    ("text", "terms", "expected"),
    [
        ("CRDT crdt Crdt", ["crdt"], 3),
        ("CRDTs", ["crdt"], 1),
        ("mcp and crdt", ["mcp", "crdt"], 2),
        ("nothing here", ["crdt"], 0),
    ],
)
def test_score_text(text, terms, expected):
    """Score counts case-insensitive substring occurrences of every term."""
    assert score_text(text, terms) == expected


def test_ranks_by_score_then_path(search_vault):
    """More occurrences rank higher; ties fall back to path order."""
    hits = search(search_vault, "crdt mcp")
    assert [(h.path, h.score) for h in hits] == [
        ("notes/crdt.md", 13),
        ("inbox/mcp.md", 12),
        ("notes/both.md", 2),
    ]


def test_case_insensitive(search_vault):
    """Query case does not matter."""
    assert search(search_vault, "CrDt") == search(search_vault, "crdt")


def test_skips_obsidian_folder(search_vault):
    """Notes under .obsidian are never searched."""
    assert all(not h.path.startswith(".obsidian") for h in search(search_vault, "crdt"))


def test_no_match_returns_empty(search_vault):
    """A query that matches nothing returns no hits."""
    assert not search(search_vault, "kubernetes")


@pytest.mark.parametrize("query", ["", "   "])
def test_blank_query_returns_nothing(search_vault, query):
    """A blank query is not a request for every note."""
    assert not search(search_vault, query)


@pytest.mark.parametrize(("limit", "count"), [(1, 1), (2, 2), (10, 3), (0, 0)])
def test_limit(search_vault, limit, count):
    """At most ``limit`` hits come back, best first."""
    hits = search(search_vault, "crdt mcp", limit=limit)
    assert len(hits) == count
    if hits:
        assert hits[0].path == "notes/crdt.md"


def test_snippet_is_line_of_first_match_and_the_next(search_vault):
    """The snippet starts at the line of the earliest match."""
    [hit] = search(search_vault, "replicated")
    assert hit.snippet == (
        "Conflict-free replicated data types (CRDT).\nA CRDT merges without locks."
    )


@pytest.mark.parametrize(
    ("text", "terms", "expected"),
    [
        ("one\ntwo\nthree", ["two"], "two\nthree"),
        ("one\ntwo\nthree", ["three"], "three"),
        ("  indented match  \n\n", ["match"], "indented match"),
        ("zz first\nyy second", ["yy", "zz"], "zz first\nyy second"),
        ("no hit", ["absent"], "no hit"),
    ],
)
def test_snippet_for(text, terms, expected):
    """Snippets start at the earliest match of any term, trimmed."""
    assert snippet_for(text, terms) == expected


def test_snippet_is_capped():
    """One huge line can't flood the agent's context."""
    snippet = snippet_for("match " + "x" * 1000, ["match"])
    assert len(snippet) == SNIPPET_MAX_CHARS
    assert snippet.endswith("…")


def test_badly_encoded_note_does_not_break_search(search_vault, vault_dir):
    """Undecodable bytes are replaced, not raised."""
    (vault_dir / "notes" / "latin1.md").write_bytes(b"caf\xe9 crdt\n")
    paths = [h.path for h in search(search_vault, "crdt")]
    assert "notes/latin1.md" in paths


def test_snippet_is_scrubbed(search_vault, vault_dir):
    """A note never captured through Weft can't leak a secret via a snippet."""
    (vault_dir / "pat.md").write_text(
        "GitHub PAT for the POC:\ngithub_pat_11ABCDEFG0123456789_abcdefghij\n"
    )
    [hit] = search(search_vault, "github")
    assert hit.snippet == "GitHub PAT for the POC:\n[REDACTED:credential]"
    assert hit.score == 1


@pytest.mark.parametrize(
    ("text", "query", "snippet"),
    [
        # Two lines cut from the middle look harmless; only the whole file
        # shows that they belong to a key or follow a password label.
        (
            "-----BEGIN PRIVATE KEY-----\nMII\nfalcon\nQqZz\n-----END PRIVATE KEY-----\nfalcon",
            "falcon",
            "falcon",
        ),
        ("a falcon password:\nhunter2abc\nend", "falcon", "a falcon [REDACTED:credential]\nend"),
    ],
)
def test_multi_line_secrets_are_scrubbed_before_the_cut(vault_dir, text, query, snippet):
    """The snippet comes from the scrubbed file, not from two scrubbed lines."""
    (vault_dir / "note.md").write_text(text)
    [hit] = search(Vault(vault_dir), query)
    assert (hit.snippet, hit.score) == (snippet, 1)


@pytest.mark.parametrize(
    "query",
    ["redacted", "credential", "email", "[REDACTED:credential]", "redacted:email] [", "category"],
)
def test_redaction_markers_are_not_searchable(vault_dir, query):
    """A marker, or the report in a captured note's frontmatter, is not content."""
    (vault_dir / "captured.md").write_text(
        '---\ntitle: "[REDACTED:email] wrote"\nredactions:\n'
        '  - { category: "credential", count: 1 }\n---\n\nsk-abc123XYZ99 bob@acme.com\n'
    )
    assert not search(Vault(vault_dir), query)


def test_words_that_also_appear_in_markers_are_still_found(vault_dir):
    """Only the marker is ignored, not a note about credentials."""
    (vault_dir / "note.md").write_text("Rotate every credential. Key: sk-abc123XYZ99")
    [hit] = search(Vault(vault_dir), "credential")
    assert hit.score == 1


@pytest.mark.parametrize(
    ("text", "terms", "expected"),
    [
        ("---\ntitle: falcon\n---\nIntro\nA falcon up\nEnd", ["falcon"], "A falcon up\nEnd"),
        ("---\ntitle: falcon\n---\nIntro", ["falcon"], "title: falcon\n---"),
        # "İ" is two characters once lowercased, and U+2028 is a line break to
        # splitlines() only: both used to move the snippet to another line.
        ("İİİİİİİİ\nfalcon\nEnd\nmore", ["falcon"], "falcon\nEnd"),
        ("one\u2028two\nfalcon\nEnd", ["falcon"], "falcon\nEnd"),
        ("one\r\nfalcon\r\nEnd", ["falcon"], "falcon\nEnd"),
        ("ΟΔΟΣ", query_terms("οδοσ"), "ΟΔΟΣ"),
        ("İstanbul", query_terms("İSTANBUL"), "İstanbul"),
    ],
)
def test_snippet_shows_the_right_line(text, terms, expected):
    """Body before frontmatter, and positions that hold in the text they cut."""
    assert snippet_for(text, terms) == expected


@pytest.mark.parametrize("before", [0, 50, 200, 233, 234, 235, 5000])
@pytest.mark.parametrize("after", [0, 5000])
def test_match_far_along_a_long_line_is_in_the_snippet(before, after):
    """Notes pasted as one paragraph still show why they matched."""
    snippet = snippet_for("intro\n" + "x " * (before // 2) + "falcon" + " y" * after, ["falcon"])
    assert "falcon" in snippet
    assert len(snippet) <= SNIPPET_MAX_CHARS


def test_fold_keeps_every_position():
    """Folding is one character for one, for every character there is."""
    everything = "".join(map(chr, range(0x110000)))
    assert len(reading.fold(everything)) == len(everything)


def test_skipping_notes_without_a_term_never_changes_the_answer(vault_dir, monkeypatch):
    """The raw-text shortcut must give exactly what searching every scrubbed note gives."""
    text = (
        "ΟΔΟΣ İstanbul Falcon password: hunter2abc, mail bob@acme.com\n"
        "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----: hunter2abc\n"
        "密码：我的口令123，然后 sk-abc123XYZ99 知识管理 call 555-123-4567 x"
    )
    (vault_dir / "raw.md").write_text(text)
    (vault_dir / "scrubbed.md").write_text(scrub(text).scrubbed_text)
    sources = (text, scrub(text).scrubbed_text)
    queries = {s[i : i + n] for s in sources for i in range(len(s)) for n in (1, 3, 6)}
    vault = Vault(vault_dir)
    fast = {query: search(vault, query) for query in queries}
    monkeypatch.setattr("weft.search.read_notes", lambda v, containing: reading.read_notes(v))
    assert {query: search(vault, query) for query in queries} == fast


def test_a_word_split_by_an_invisible_character_is_found(vault_dir):
    """The scrubber drops zero-width characters, so the shortcut must as well."""
    (vault_dir / "zw.md").write_text("water\u200bmelon a@b.com", encoding="utf-8")
    assert [hit.path for hit in search(Vault(vault_dir), "watermelon")] == ["zw.md"]


def test_a_note_is_found_by_its_file_name(tmp_path):
    """The file name is the title, so it counts, and for more than one mention."""
    (tmp_path / "Redis eviction.md").write_text("---\ntags: [db]\n---\n\n# LRU\nor LFU\nrest")
    (tmp_path / "log.md").write_text("redis " * 3)
    (tmp_path / "膝盖康复.md").write_text("每天十分钟")
    (tmp_path / "redis empty.md").write_text("")
    hits = search(Vault(tmp_path), "REDIS")
    assert [(hit.path, hit.score) for hit in hits] == [
        ("Redis eviction.md", 10),
        ("redis empty.md", 10),
        ("log.md", 3),
    ]
    assert hits[0].snippet == "# LRU\nor LFU"  # nothing to point at: the opening lines
    assert hits[1].snippet == ""
    assert [hit.path for hit in search(Vault(tmp_path), "膝盖")] == ["膝盖康复.md"]


def test_a_withheld_or_redacted_name_cannot_be_searched(tmp_path):
    """Nor can the marker an earlier redaction left in a name."""
    (tmp_path / "eve@acme.com.md").write_text("text")
    (tmp_path / "about [REDACTED:email].md").write_text("text")
    for query in ("eve", "acme", "email", "redacted"):
        assert not search(Vault(tmp_path), query)


def test_folders_are_not_part_of_the_name(tmp_path):
    """A folder name would match every note in it."""
    (tmp_path / "redis").mkdir()
    (tmp_path / "redis" / "a.md").write_text("text")
    assert not search(Vault(tmp_path), "redis")
