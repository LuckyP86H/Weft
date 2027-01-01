"""The read boundary: raw vault text and secret-looking names never reach a client."""

import ast
import os
from pathlib import Path

import pytest
from mcp import Client, MCPError

import weft
from weft import reading
from weft.scrub import scrub
from weft.server import build_server
from weft.vault import Vault

# Notes whose *name* is the secret. All of it is made up.
SECRET_NAMES = [
    "notes/bob@acme.com.md",
    "notes/AKIAABCDEFGHIJKLMNOP.md",
    "call 555-123-4567/b2.md",
]


def make_link(link, target):
    """Create a real symlink, or skip the test where that is not allowed."""
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks on this platform")


def put(vault_dir, relative, text):
    """Write a note, creating its folder."""
    path = vault_dir / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


async def call(vault_dir, tool, **args):
    """Call one tool on a fresh server over the in-memory MCP client."""
    async with Client(build_server(Vault(vault_dir))) as client:
        return await client.call_tool(tool, args)


def _reads_a_file(node):
    """True for ``x.read_text()``, ``x.read_bytes()`` and any ``open`` that can read."""
    if not isinstance(node, ast.Call):
        return False
    name = getattr(node.func, "attr", getattr(node.func, "id", ""))
    if name in ("read_text", "read_bytes"):
        return True
    write_only = "O_WRONLY" in ast.unparse(node) or any(
        isinstance(arg, ast.Constant) and arg.value in ("x", "w", "a")
        for arg in [*node.args, *(keyword.value for keyword in node.keywords)]
    )
    return name == "open" and not write_only


def test_only_reading_py_reads_vault_files():
    """A second place that reads notes would be a second place to forget the scrubber.

    config.py and discovery.py read Weft's and Obsidian's settings, not notes.
    """
    package = Path(weft.__file__).parent
    readers = {
        path.relative_to(package).as_posix()
        for path in package.rglob("*.py")
        if any(map(_reads_a_file, ast.walk(ast.parse(path.read_text(encoding="utf-8")))))
    }
    assert "reading.py" in readers  # the check itself still works
    assert readers <= {"reading.py", "config.py", "discovery.py"}


async def test_secret_looking_paths_are_withheld_and_counted(vault_dir):
    """Such notes are in no result; vault_info says how many there are, not which."""
    for name in SECRET_NAMES:
        put(vault_dir, name, "falcon kickoff")
    put(vault_dir, "notes/plain.md", "falcon kickoff")
    found = await call(vault_dir, "weft_search", query="falcon")
    linked = await call(vault_dir, "weft_suggest_links", text="falcon kickoff")
    info = await call(vault_dir, "weft_vault_info")
    assert [h["path"] for h in found.structured_content["result"]] == ["notes/plain.md"]
    assert [h["candidate"] for h in linked.structured_content["result"]] == ["[[plain]]"]
    assert info.structured_content["note_count"] == 7
    assert info.structured_content["notes_withheld"] == 3


async def test_vault_info_scrubs_the_root_and_is_read_only(vault_dir):
    """The vault's own folder name can hold an email address too."""
    root = vault_dir.rename(vault_dir.with_name("bob@acme.com"))
    async with Client(build_server(Vault(root))) as client:
        [tool] = [t for t in (await client.list_tools()).tools if t.name == "weft_vault_info"]
        info = await client.call_tool("weft_vault_info", {})
    assert tool.annotations.read_only_hint is True
    assert info.structured_content["root"].endswith("[REDACTED:email]")


async def test_every_refused_note_path_gives_the_same_error(vault_dir):
    """The error can't tell a missing note from a hidden, outside or withheld one."""
    put(vault_dir, ".trash/x.md", "falcon")
    put(vault_dir, "../outside.md", "falcon")
    put(vault_dir, SECRET_NAMES[0], "falcon")
    put(vault_dir, "huge.md", "falcon " * (reading.MAX_NOTE_BYTES // 7 + 1))
    make_link(vault_dir / "link.md", vault_dir / ".trash" / "x.md")
    errors = set()
    for path in (
        "missing.md",
        ".trash/x.md",
        ".trash/missing.md",
        "../outside.md",
        "link.md",
        "huge.md",
        SECRET_NAMES[0],
        "notes/eve@acme.com.md",  # does not exist
    ):
        result = await call(vault_dir, "weft_suggest_links", note_path=path)
        assert result.is_error
        message = result.content[0].text
        assert "@acme" not in message
        errors.add(message.replace(path, "PATH").replace("notes/[REDACTED:email]", "PATH"))
    assert len(errors) == 1


@pytest.mark.parametrize("target", ["../outside.md", ".trash/x.md", ".obsidian/x.md"])
async def test_symlinks_do_not_carry_text_across_the_boundary(vault_dir, target):
    """Neither search nor link suggestions read through a link that leaves the vault."""
    put(vault_dir, target, "falcon kickoff")
    make_link(vault_dir / "notes" / "link.md", vault_dir / target)
    for tool, args in (
        ("weft_search", {"query": "falcon"}),
        ("weft_suggest_links", {"text": "falcon kickoff"}),
    ):
        result = await call(vault_dir, tool, **args)
        assert result.structured_content == {"result": []}


async def test_one_bad_file_does_not_break_a_call(vault_dir, monkeypatch):
    """Unreadable, oversized and binary files are skipped; the rest is searched."""
    put(vault_dir, "good.md", "falcon")
    put(vault_dir, "locked.md", "falcon")
    put(vault_dir, "huge.md", "falcon " * (reading.MAX_NOTE_BYTES // 7 + 1))
    # Saved as UTF-16, the scrubber sees "h\0u\0n\0..." and recognises nothing.
    (vault_dir / "utf16.md").write_bytes("falcon password: hunter2abc".encode("utf-16"))
    original = os.open

    def locked(path, *args, **kwargs):
        if str(path).endswith("locked.md"):  # chmod would not stop a test run by root
            raise PermissionError(path)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", locked)
    found = await call(vault_dir, "weft_search", query="falcon f\0a")
    linked = await call(vault_dir, "weft_suggest_links", text="the falcon")
    assert [h["path"] for h in found.structured_content["result"]] == ["good.md"]
    assert [h["candidate"] for h in linked.structured_content["result"]] == ["[[good]]"]


async def test_a_badly_encoded_file_name_does_not_break_a_call(vault_dir):
    """A name that is not valid UTF-8 can't be sent, so that note is withheld."""
    try:
        put(vault_dir, "caf\udce9.md", "falcon")
    except (OSError, UnicodeError):
        pytest.skip("this file system only takes valid names")
    put(vault_dir, "good.md", "falcon")
    found = await call(vault_dir, "weft_search", query="falcon")
    info = await call(vault_dir, "weft_vault_info")
    assert [h["path"] for h in found.structured_content["result"]] == ["good.md"]
    assert info.structured_content["notes_withheld"] == 1


async def test_conventions_are_checked_again_on_every_read(vault_dir):
    """AGENTS.md may turn into a link out of the vault, or vanish, after startup."""
    put(vault_dir, "AGENTS.md", "# Rules")
    put(vault_dir, "../outside.md", "falcon")
    async with Client(build_server(Vault(vault_dir))) as client:
        result = await client.read_resource("weft://conventions")
        assert result.contents[0].text == "# Rules"
        (vault_dir / "AGENTS.md").unlink()
        with pytest.raises(MCPError, match="AGENTS.md is gone"):
            await client.read_resource("weft://conventions")
        make_link(vault_dir / "AGENTS.md", vault_dir.parent / "outside.md")
        with pytest.raises(MCPError, match="AGENTS.md is gone"):
            await client.read_resource("weft://conventions")


# Where a secret sits, a made-up secret, and a different one of the same kind.
# A client must not be able to tell a note with the first from one with the second.
PROBED = [
    ("password: {}", "hunter2abc", "Zq9!vW4k"),
    ("password:\n{}", "MiXed77pw", "tr0ub4dor"),
    ("key {} here", "sk-abc123XYZ99", "sk-QWE456rty00"),
    ("mail {} today", "bob.lee@acme.com", "eve_x@corp.org"),
    ("call {} today", "555-123-4567", "777 987 6543"),
    ("密码：{}", "我的口令8812", "别的密语4431"),
    (
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        "MIIEvQ\nqK7xTz",
        "AAAAB3\nzz01Yp",
    ),
]


async def test_no_query_can_spell_out_a_secret(tmp_path):
    """Prefix probing: every substring of a planted secret, 3 characters or more,
    gives the same answer whether the notes hold that secret or another one."""
    for number, (place, secret, other) in enumerate(PROBED):
        for folder, value in (("planted", secret), ("other", other)):
            path = f"{folder}/note{number}.md"
            put(tmp_path, path, f"Falcon notes\n{place.format(value)}\nLast line\n")
    probes = {
        secret[start:end]
        for _, secret, _ in PROBED
        for start in range(len(secret))
        for end in range(start + 3, len(secret) + 1)
    }
    async with (
        Client(build_server(Vault(tmp_path / "planted"))) as planted,
        Client(build_server(Vault(tmp_path / "other"))) as control,
    ):
        for probe in sorted(probes):
            for call_args in (
                ("weft_search", {"query": probe}),
                ("weft_suggest_links", {"text": f"falcon {probe}"}),
            ):
                answer = await planted.call_tool(*call_args)
                assert not answer.is_error
                assert answer.content == (await control.call_tool(*call_args)).content, probe
        # A hit would have been noticed: the text around each secret is found.
        found = await planted.call_tool("weft_search", {"query": "falcon"})
        assert len(found.structured_content["result"]) == len(PROBED)


YEARS = "Plans 2001-2003 2005"


@pytest.mark.parametrize(
    "hub",
    [
        "Team (Q3) 2001-2003",
        "知识管理",
        pytest.param(
            YEARS,
            marks=pytest.mark.skipif(
                scrub(YEARS).scrubbed_text != YEARS, reason="the scrubber takes it for a phone"
            ),
        ),
    ],
)
async def test_hub_is_written_as_the_note_is_named(vault_dir, hub):
    """A name the scrubber leaves alone works, bare or as a wikilink with an alias."""
    put(vault_dir, f"notes/{hub}.md", "# hub")
    for given in (hub, f"[[{hub}]]", f"[[{hub}|bob@acme.com]]"):
        result = await call(vault_dir, "weft_capture", text="x", source_type="thought", hub=given)
        assert not result.is_error
        written = (vault_dir / result.structured_content["note_path"]).read_text(encoding="utf-8")
        assert f'hub: "[[{hub}]]"' in written
        assert "bob@acme.com" not in written


@pytest.mark.parametrize("exists", [True, False])
@pytest.mark.parametrize("hub", ["bob@acme.com", "[[AKIAABCDEFGHIJKLMNOP]]", "call 555-123-4567"])
async def test_secret_looking_hub_is_refused_without_an_echo(vault_dir, hub, exists):
    """Same clear answer whether or not such a note exists, and nothing is written."""
    name = hub.strip("[]")
    if exists:
        put(vault_dir, f"notes/{name}.md", "# hub")
    result = await call(vault_dir, "weft_capture", text="x", source_type="thought", hub=hub)
    assert result.is_error
    message = result.content[0].text
    assert "hub looks like it contains a secret" in message
    assert name not in message
    assert [p.name for p in (vault_dir / "inbox").iterdir()] == ["a.md"]


@pytest.mark.parametrize("hub", ["Nope", "[[Nope|bob@acme.com]]", "[[Nope#sk-abc123XYZ99]]"])
async def test_unknown_hub_error_leaks_nothing(vault_dir, hub):
    """The name asked for doesn't come back, nor do names of other notes."""
    result = await call(vault_dir, "weft_capture", text="x", source_type="thought", hub=hub)
    message = result.content[0].text
    assert result.is_error
    assert message.endswith("without the folder or .md") and "Top" not in message


async def test_hub_in_a_hidden_outside_or_withheld_place_is_unknown(vault_dir):
    """Hubs follow the same boundary as every other lookup."""
    put(vault_dir, ".trash/Trashed.md", "# hub")
    put(vault_dir, "../Outside.md", "# hub")
    put(vault_dir, "bob@acme.com/Withheld.md", "# hub")
    make_link(vault_dir / "Linked.md", vault_dir / ".." / "Outside.md")
    for hub in ("Trashed", "Outside", "Withheld", "Linked"):
        result = await call(vault_dir, "weft_capture", text="x", source_type="thought", hub=hub)
        assert result.is_error
        assert "existing note" in result.content[0].text


def test_frontmatter_with_windows_line_endings_is_still_frontmatter():
    """A note saved with CRLF (or a BOM) does not leak its frontmatter as body."""
    text = "---\r\ntitle: falcon\r\n---\r\nbody\r\n"
    assert text[reading.body_start(text):] == "body\r\n"
    text = "\ufeff---\ntitle: falcon\n---\nbody\n"
    assert text[reading.body_start(text):] == "body\n"


async def test_a_pipe_named_like_a_note_is_skipped_not_waited_on(vault_dir):
    """A FIFO in the vault must not hang a search waiting for a writer."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("no fifos here")
    put(vault_dir, "good.md", "falcon")
    os.mkfifo(vault_dir / "pipe.md")
    found = await call(vault_dir, "weft_search", query="falcon")
    assert [h["path"] for h in found.structured_content["result"]] == ["good.md"]
