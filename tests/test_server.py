"""The MCP layer, exercised through a real MCP client (in memory, no subprocess)."""

# pylint: disable=redefined-outer-name
# Test parameters deliberately reuse the fixture's name: that is how pytest
# injects fixtures. Pylint reads it as shadowing; it isn't.

import errno
import re

import pytest
from mcp import Client

from weft.links import idf
from weft.server import build_server
from weft.vault import Vault


@pytest.fixture
def mcp_client(vault_dir):
    """An in-memory MCP client bound to a temp vault."""
    return Client(build_server(Vault(vault_dir)))


async def test_lists_registered_tools(mcp_client):
    """The server exposes exactly the v0.1 tools registered so far."""
    async with mcp_client:
        tools = await mcp_client.list_tools()
    assert sorted(t.name for t in tools.tools) == [
        "weft_capture",
        "weft_read_note",
        "weft_recent",
        "weft_scrub",
        "weft_search",
        "weft_suggest_links",
        "weft_vault_info",
    ]


async def test_capture_tool_declares_write_annotations(mcp_client):
    """weft_capture is annotated as a non-destructive write, not read-only."""
    async with mcp_client:
        tools = await mcp_client.list_tools()
    capture_tool = next(t for t in tools.tools if t.name == "weft_capture")
    assert capture_tool.annotations is not None
    assert capture_tool.annotations.read_only_hint is False
    assert capture_tool.annotations.destructive_hint is False
    assert capture_tool.annotations.idempotent_hint is False


@pytest.mark.parametrize(
    "name",
    ["weft_read_note", "weft_recent", "weft_scrub", "weft_search", "weft_suggest_links"],
)
async def test_reading_tools_are_annotated_read_only(mcp_client, name):
    """Tools that only read say so, so a client need not ask before each call."""
    async with mcp_client:
        tools = await mcp_client.list_tools()
    tool = next(t for t in tools.tools if t.name == name)
    assert tool.annotations is not None
    assert tool.annotations.read_only_hint is True


async def test_every_parameter_is_described_briefly(mcp_client):
    """Descriptions are sent with every conversation: each exists and stays short."""
    async with mcp_client:
        tools = await mcp_client.list_tools()
    for tool in tools.tools:
        for name, schema in tool.input_schema.get("properties", {}).items():
            assert 0 < len(schema.get("description", "")) <= 80, (tool.name, name)


async def test_every_tool_schema_forbids_other_arguments(mcp_client):
    """A client can see from the schema that extra arguments are refused."""
    async with mcp_client:
        tools = await mcp_client.list_tools()
    assert all(tool.input_schema["additionalProperties"] is False for tool in tools.tools)


async def test_misspelled_dry_run_writes_nothing(mcp_client, vault_dir):
    """An unknown argument fails the call, naming it and the valid ones, not its value."""
    before = sorted(p.name for p in (vault_dir / "inbox").iterdir())
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_capture", {"text": "x", "source_type": "thought", "dryrun": "my-secret"}
        )
    assert result.is_error
    message = result.content[0].text
    assert "unknown argument 'dryrun'" in message
    assert message.endswith("domain, hub, tags, dry_run")
    assert "my-secret" not in message
    assert sorted(p.name for p in (vault_dir / "inbox").iterdir()) == before


async def test_unknown_tool_and_argument_names_are_not_echoed(mcp_client):
    """A secret sent as a tool or argument name must not come back in the error."""
    async with mcp_client:
        result = await mcp_client.call_tool("my-secret-tool", {})
        assert result.is_error
        assert "my-secret" not in result.content[0].text
        assert "weft_capture" in result.content[0].text
        result = await mcp_client.call_tool(
            "weft_capture", {"text": "x", "source_type": "thought", "my-secret-arg": 1}
        )
        assert result.is_error
        assert "my-secret" not in result.content[0].text
        assert "Valid arguments:" in result.content[0].text


async def test_validation_errors_do_not_repeat_the_value(mcp_client):
    """The agent learns which argument is wrong and why, without its value."""
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_capture", {"text": "x", "source_type": "my-secret", "tags": ["a", ["my-secret"]]}
        )
    assert result.is_error
    message = result.content[0].text
    assert "source_type: Input should be 'article'" in message
    assert "tags.1: Input should be a valid string" in message
    assert "my-secret" not in message


async def test_a_crash_is_logged_without_the_exception_text(mcp_client, monkeypatch, caplog):
    """An exception's message can quote an argument, so only its type and place are logged."""

    def crash(text, _terms):
        raise RuntimeError(f"cannot handle {text}")

    monkeypatch.setattr("weft.tools.scrub.scrub", crash)
    async with mcp_client:
        result = await mcp_client.call_tool("weft_scrub", {"text": "my-secret"})
    assert result.is_error
    assert result.content[0].text == "Error executing tool weft_scrub"
    crashes = [r.getMessage() for r in caplog.records if r.name == "weft.server"]
    assert len(crashes) == 1
    assert "RuntimeError" in crashes[0]
    assert "in crash" in crashes[0]
    assert "my-secret" not in caplog.text


async def test_vault_info_reports_the_injected_vault(mcp_client, vault_dir):
    """weft_vault_info reports the vault the server was built with."""
    async with mcp_client:
        result = await mcp_client.call_tool("weft_vault_info", {})
    assert result.structured_content == {
        "root": str(vault_dir.resolve()),
        "is_obsidian_vault": True,
        "note_count": 3,
        "notes_withheld": 0,
        "paths_excluded": 0,
        "conventions_file": None,
    }


async def test_vault_without_agents_md_has_no_conventions(mcp_client):
    """No AGENTS.md: no resource, and the instructions don't mention one."""
    async with mcp_client:
        resources = await mcp_client.list_resources()
        assert resources.resources == []
        assert "weft://conventions" not in (mcp_client.instructions or "")


async def test_agents_md_is_offered_as_a_scrubbed_resource(vault_dir):
    """AGENTS.md is listed, read fresh, scrubbed, and pointed to by the instructions."""
    agents = vault_dir / "AGENTS.md"
    agents.write_text("# Rules\nhub: [[Dashboard]]\nowner: me@acme.com\n")
    async with Client(build_server(Vault(vault_dir))) as client:
        resources = await client.list_resources()
        assert [str(r.uri) for r in resources.resources] == ["weft://conventions"]
        assert "weft://conventions" in client.instructions
        agents.write_text("# Rules v2\nowner: me@acme.com\n")
        result = await client.read_resource("weft://conventions")
        info = await client.call_tool("weft_vault_info", {})
    [content] = result.contents
    assert content.text == "# Rules v2\nowner: [REDACTED:email]\n"
    assert content.mime_type == "text/markdown"
    assert info.structured_content["conventions_file"] == "AGENTS.md"


async def test_scrub_tool_redacts_and_reports_counts(mcp_client):
    """weft_scrub returns scrubbed text and a counts-only report over MCP."""
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_scrub", {"text": "key sk-abc123XYZ, mail me@acme.com"}
        )
    assert result.structured_content == {
        "scrubbed_text": "key [REDACTED:credential], mail [REDACTED:email]",
        "redactions": [
            {"category": "credential", "count": 1},
            {"category": "email", "count": 1},
        ],
    }


async def test_capture_tool_files_a_scrubbed_note(mcp_client, vault_dir):
    """weft_capture writes a scrubbed note into the inbox and reports counts."""
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_capture",
            {"text": "mail me@acme.com about the plan", "source_type": "thought"},
        )
    data = result.structured_content
    assert data["redactions"] == [{"category": "email", "count": 1}]
    assert re.fullmatch(
        r"inbox/\d{4}-\d{2}-\d{2}-\d{4}-mail-redacted-email-about-the\.md",
        data["note_path"],
    )
    written = (vault_dir / data["note_path"]).read_text(encoding="utf-8")
    assert "me@acme.com" not in written
    assert "[REDACTED:email]" in written


async def test_capture_tool_writes_vault_fields(mcp_client, vault_dir):
    """summary, domain, hub and tags pass through MCP into the frontmatter."""
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_capture",
            {
                "text": "a thought",
                "source_type": "thought",
                "note_type": "reflection",
                "summary": "One line.",
                "domain": "Thought Stream",
                "hub": "top",
                "tags": ["inbox/thoughts"],
            },
        )
    assert not result.is_error
    written = (vault_dir / result.structured_content["note_path"]).read_text(encoding="utf-8")
    assert 'type: "reflection"' in written
    assert 'hub: "[[top]]"' in written
    assert 'summary: "One line."' in written
    assert '  - "inbox/thoughts"' in written


async def test_capture_tool_explains_an_unknown_hub(mcp_client):
    """A hub that does not exist comes back as a readable tool error."""
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_capture", {"text": "x", "source_type": "thought", "hub": "Nope"}
        )
    assert result.is_error
    assert "existing note" in result.content[0].text


async def test_capture_tool_rejects_unknown_source_type(mcp_client, vault_dir):
    """An unknown source_type is rejected before any file is written."""
    before = sorted(p.name for p in (vault_dir / "inbox").iterdir())
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_capture", {"text": "x", "source_type": "gossip"}
        )
    assert result.is_error
    assert sorted(p.name for p in (vault_dir / "inbox").iterdir()) == before


async def test_capture_tool_returns_human_readable_summary(mcp_client):
    """The text content is a one-line summary, not raw JSON."""
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_capture",
            {"text": "mail me@acme.com", "source_type": "thought"},
        )
    assert not result.is_error
    text = result.content[0].text
    assert text.startswith("Captured to inbox/")
    assert "redacted: email x 1" in text
    # The machine-readable side is still there too.
    assert result.structured_content["dry_run"] is False
    assert result.structured_content["redactions"] == [
        {"category": "email", "count": 1}
    ]


async def test_capture_tool_dry_run_writes_nothing(mcp_client, vault_dir):
    """dry_run previews the filename without touching the inbox."""
    before = sorted(p.name for p in (vault_dir / "inbox").iterdir())
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_capture",
            {"text": "mail me@acme.com", "source_type": "thought", "dry_run": True},
        )
    assert not result.is_error
    assert sorted(p.name for p in (vault_dir / "inbox").iterdir()) == before
    assert result.content[0].text.startswith("[dry run] would capture to inbox/")
    assert result.structured_content["dry_run"] is True


async def test_capture_tool_explains_a_failed_write(mcp_client, monkeypatch):
    """A disk error reaches the agent as its reason only, without the path."""

    def full_disk(*_args):
        raise OSError(errno.ENOSPC, "No space left on device", "/private/path.md")

    monkeypatch.setattr(Vault, "create_unique", full_disk)
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_capture", {"text": "x", "source_type": "thought"}
        )
    assert result.is_error
    assert result.content[0].text.endswith("could not write the note: No space left on device")


async def test_capture_tool_rejects_empty_text(mcp_client, vault_dir):
    """Empty text is rejected before any file is written."""
    before = sorted(p.name for p in (vault_dir / "inbox").iterdir())
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_capture", {"text": "   ", "source_type": "thought"}
        )
    assert result.is_error
    # The agent must be told why, not just "Error executing tool".
    assert "text must not be empty" in result.content[0].text
    assert sorted(p.name for p in (vault_dir / "inbox").iterdir()) == before


async def test_search_tool_returns_ranked_hits(mcp_client, vault_dir):
    """weft_search returns vault-relative paths, snippets and scores over MCP."""
    (vault_dir / "notes" / "crdt.md").write_text("CRDTs merge.\nCRDT again.\n")
    async with mcp_client:
        result = await mcp_client.call_tool("weft_search", {"query": "crdt"})
    assert result.is_error is False
    assert result.structured_content == {
        "result": [
            {"path": "notes/crdt.md", "snippet": "CRDTs merge.\nCRDT again.", "score": 12}
        ]
    }


@pytest.mark.parametrize(
    "args",
    [{"query": ""}, {"query": "a", "limit": 0}, {"query": "a", "limit": 51}, {}],
)
async def test_search_tool_rejects_invalid_input(mcp_client, args):
    """Schema constraints reject bad input before the search function runs."""
    async with mcp_client:
        result = await mcp_client.call_tool("weft_search", args)
    assert result.is_error is True


async def test_suggest_links_tool_ranks_candidates(mcp_client, vault_dir):
    """weft_suggest_links returns wikilink candidates with shared terms over MCP."""
    (vault_dir / "notes" / "crdt.md").write_text("CRDTs replicate state without locks.")
    async with mcp_client:
        result = await mcp_client.call_tool(
            "weft_suggest_links", {"text": "Replicate state with CRDTs"}
        )
    assert result.is_error is False
    assert result.structured_content == {
        "result": [
            {
                "candidate": "[[crdt]]",
                "score": round(3 * idf(1, 4), 3),
                "matched_terms": ["crdts", "replicate", "state"],
            }
        ]
    }


async def test_suggest_links_tool_accepts_a_note_path_without_md(mcp_client, vault_dir):
    """notes/b and notes/b.md name the same note, also when the name has a dot."""
    for name in ("one.v2", "two"):
        (vault_dir / "notes" / f"{name}.md").write_text("CRDTs replicate state.")
    async with mcp_client:
        short, full = [
            await mcp_client.call_tool("weft_suggest_links", {"note_path": path})
            for path in ("notes/one.v2", "notes/one.v2.md")
        ]
    assert short.structured_content == full.structured_content
    assert [hit["candidate"] for hit in full.structured_content["result"]] == ["[[two]]"]


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({}, "exactly one of note_path or text"),
        ({"note_path": "top.md", "text": "both given"}, "exactly one of note_path or text"),
        ({"note_path": "../outside.md"}, "escapes the vault"),
        ({"note_path": "../outside"}, "escapes the vault"),
        ({"note_path": "readme.txt"}, "No markdown note at: readme.txt ("),
        ({"note_path": "missing.md"}, "No markdown note at: missing.md"),
    ],
)
async def test_suggest_links_tool_explains_bad_input(mcp_client, args, message):
    """The agent sees why a call failed, so it can fix it, not a bare error."""
    async with mcp_client:
        result = await mcp_client.call_tool("weft_suggest_links", args)
    assert result.is_error is True
    assert message in result.content[0].text


@pytest.mark.parametrize(
    "args",
    [
        {},
        {"note_path": "top.md", "text": "both given"},
        {"note_path": "../outside.md"},
        {"note_path": "missing.md"},
        {"text": ""},
        {"text": "a", "limit": 0},
    ],
)
async def test_suggest_links_tool_rejects_invalid_input(mcp_client, args):
    """Bad input comes back as a tool error, not a crash or an empty answer."""
    async with mcp_client:
        result = await mcp_client.call_tool("weft_suggest_links", args)
    assert result.is_error is True


async def test_read_note_returns_a_long_note_in_pages(mcp_client, vault_dir):
    """Following next_offset gives the whole note once, and then null."""
    text = "".join(f"line {i} 缓存\n" for i in range(3000))
    (vault_dir / "long.md").write_text(text, encoding="utf-8")
    pages, offset = [], 0
    async with mcp_client:
        while offset is not None:
            result = await mcp_client.call_tool(
                "weft_read_note", {"note_path": "[[long]]", "offset": offset}
            )
            data = result.structured_content
            assert data["note_path"] == "long.md"
            assert data["total_chars"] == len(text)
            pages.append(data["text"])
            offset = data["next_offset"]
    assert len(pages) > 1
    assert "".join(pages) == text


async def test_read_note_explains_an_offset_past_the_end(mcp_client):
    """The agent is told how long the note is, not handed an empty page."""
    async with mcp_client:
        result = await mcp_client.call_tool("weft_read_note", {"note_path": "top", "offset": 99})
    assert result.is_error is True
    assert "the note has 5 characters" in result.content[0].text
