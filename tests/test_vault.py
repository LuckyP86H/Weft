"""The vault boundary: notes are found, escapes are refused."""

import errno
import io

import pytest

from weft.vault import PathEscapeError, Vault, VaultError


def test_iter_notes_skips_obsidian_dir_and_non_markdown(vault_dir):
    """Only user markdown notes are yielded, in sorted order."""
    names = [p.name for p in Vault(vault_dir).iter_notes()]
    assert names == ["a.md", "b.md", "top.md"]


def test_info(vault_dir):
    """info() reports the path, the Obsidian check, and the note count."""
    info = Vault(vault_dir).info()
    assert info.note_count == 3
    assert info.is_obsidian_vault is True
    assert info.root == str(vault_dir.resolve())


def test_conventions_file_is_found_only_at_the_root(vault_dir):
    """AGENTS.md counts only at the vault root, not in a subfolder."""
    vault = Vault(vault_dir)
    (vault_dir / "notes" / "AGENTS.md").write_text("not the vault's rules")
    assert vault.conventions_path is None
    assert vault.info().conventions_file is None
    (vault_dir / "AGENTS.md").write_text("# Rules")
    assert vault.conventions_path == vault_dir.resolve() / "AGENTS.md"
    assert vault.info().conventions_file == "AGENTS.md"


def link_or_skip(link, target):
    """Create a real symlink, or skip the test where that is not allowed."""
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks on this platform")


@pytest.mark.parametrize(
    ("link", "target"),
    [
        ("notes/out.md", "../outside.md"),
        ("notes/trash.md", ".trash/old.md"),
        ("notes/obsidian.md", ".obsidian/plugin-note.md"),
        ("notes/tool.md", ".tool/cache.md"),
        ("notes/broken.md", "gone.md"),
        ("notes/loop.md", "notes/loop.md"),
        ("notes/alias.md", "top.md"),
        ("folder", "../outside"),
        ("trashed", ".trash"),
    ],
)
def test_iter_notes_never_lists_a_symlink(vault_dir, link, target):
    """A link out of the vault or into a hidden folder is not read, and a link to
    a visible note does not list that note twice."""
    (vault_dir.parent / "outside").mkdir()
    for hidden in ("../outside.md", "../outside/x.md", ".trash/old.md", ".tool/cache.md"):
        (vault_dir / hidden).parent.mkdir(exist_ok=True)
        (vault_dir / hidden).write_text("private")
    link_or_skip(vault_dir / link, vault_dir / target)
    vault = Vault(vault_dir)
    assert [p.name for p in vault.iter_notes()] == ["a.md", "b.md", "top.md"]
    assert vault.info().note_count == 3


def test_iter_notes_skips_dot_files_and_dot_folders(vault_dir):
    """Obsidian does not show dot files (macOS writes ``._note.md``) either."""
    (vault_dir / "._top.md").write_text("x")
    (vault_dir / "notes" / ".drafts").mkdir()
    (vault_dir / "notes" / ".drafts" / "d.md").write_text("x")
    assert [p.name for p in Vault(vault_dir).iter_notes()] == ["a.md", "b.md", "top.md"]


def test_a_vault_inside_a_dot_folder_still_works(tmp_path):
    """Only folders below the vault root can be hidden, not the ones above it."""
    root = tmp_path / ".sync" / "vault"
    root.mkdir(parents=True)
    (root / "a.md").write_text("x")
    vault = Vault(root)
    assert list(vault.iter_notes()) == [vault.root / "a.md"]
    assert vault.locate("a.md") == vault.root / "a.md"


def test_locate_follows_a_link_to_a_visible_note(vault_dir):
    """A symlink that stays inside the visible vault leads to the real note."""
    link_or_skip(vault_dir / "alias.md", vault_dir / "notes" / "b.md")
    vault = Vault(vault_dir)
    assert vault.locate("alias.md") == vault.root / "notes" / "b.md"


@pytest.mark.parametrize(
    "path",
    [
        ".obsidian/plugin-note.md",
        ".obsidian/../top.md",
        "notes/../.obsidian/plugin-note.md",
        "../MyVault/top.md",
        "/etc/passwd",
        "notes",
        "missing.md",
        "nul\0.md",
        "x" * 5000,
        "hop/top.md",
        "hop.md",
    ],
)
def test_locate_refuses_hidden_outside_and_unusable_paths(vault_dir, path):
    """The path as given is checked, and so is the file it leads to."""
    link_or_skip(vault_dir / "hop", vault_dir / ".obsidian")
    link_or_skip(vault_dir / "hop.md", vault_dir / ".obsidian" / "plugin-note.md")
    (vault_dir / ".obsidian" / "top.md").write_text("hidden")
    assert Vault(vault_dir).locate(path) is None


@pytest.mark.parametrize("target", ["../outside.md", ".trash/AGENTS.md"])
def test_conventions_file_must_not_link_out_of_sight(vault_dir, target):
    """AGENTS.md is served to the agent, so the same boundary applies to it."""
    (vault_dir / target).parent.mkdir(exist_ok=True)
    (vault_dir / target).write_text("private")
    link_or_skip(vault_dir / "AGENTS.md", vault_dir / target)
    assert Vault(vault_dir).conventions_path is None
    assert Vault(vault_dir).info().conventions_file is None


def test_plain_folder_is_not_flagged_as_obsidian_vault(tmp_path):
    """A folder without .obsidian is not an Obsidian vault."""
    assert Vault(tmp_path).info().is_obsidian_vault is False


def test_missing_root_rejected(tmp_path):
    """A vault root must be an existing directory."""
    with pytest.raises(VaultError):
        Vault(tmp_path / "nope")


def test_resolve_stays_inside(vault_dir):
    """Vault-relative paths resolve to inside the vault."""
    v = Vault(vault_dir)
    assert v.resolve("inbox/a.md") == (vault_dir / "inbox" / "a.md").resolve()


@pytest.mark.parametrize("bad", ["../outside.md", "inbox/../../outside.md", "/etc/passwd"])
def test_resolve_rejects_escapes(vault_dir, bad):
    """.. segments and absolute paths are refused."""
    with pytest.raises(PathEscapeError):
        Vault(vault_dir).resolve(bad)


def test_resolve_rejects_symlink_escape(vault_dir, tmp_path):
    """Symlinks pointing outside the vault are refused."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (vault_dir / "link").symlink_to(outside)
    with pytest.raises(PathEscapeError):
        Vault(vault_dir).resolve("link/secret.md")


def test_create_unique_leaves_nothing_behind_when_it_fails(vault_dir, monkeypatch):
    """Text that cannot be encoded, or a disk that fills up, leaves no broken note."""
    vault = Vault(vault_dir)
    with pytest.raises(UnicodeEncodeError):
        vault.create_unique("new", "n.md", "cut-off emoji \ud83d")
    assert not (vault_dir / "new").exists()

    class FullDisk(io.TextIOWrapper):
        """A file that takes some of the text and then fails."""

        def write(self, text):
            super().write(text[:3])
            self.flush()
            raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(
        type(vault_dir), "open", lambda path, mode, encoding: FullDisk(io.FileIO(path, mode))
    )
    with pytest.raises(OSError, match="No space left"):
        vault.create_unique("new", "n.md", "some text")
    assert not list((vault_dir / "new").iterdir())


def test_inbox_linked_into_a_hidden_folder_is_refused(vault_dir):
    """A capture there would be invisible to search and to Obsidian."""
    try:
        (vault_dir / "drop").symlink_to(vault_dir / ".obsidian")
    except OSError:
        pytest.skip("no symlinks here")
    vault = Vault(vault_dir)
    for write in (lambda: vault.create_unique("drop", "a.md", "x"),
                  lambda: vault.peek_unique("drop", "a.md")):  # fmt: skip
        with pytest.raises(PathEscapeError):
            write()
    assert not (vault_dir / ".obsidian" / "a.md").exists()


def test_peek_unique_fails_where_a_write_would(vault_dir):
    """A dry run must not promise a note in a folder blocked by a file."""
    (vault_dir / "blocked").write_text("a file, not a folder")
    vault = Vault(vault_dir)
    with pytest.raises(VaultError, match="blocked by a file"):
        vault.peek_unique("blocked/inbox", "n.md")
    with pytest.raises(VaultError, match="blocked by a file"):
        vault.peek_unique("blocked", "n.md")


def test_an_excluded_path_does_not_exist_for_weft(vault_dir):
    """Not listed, not opened, not reached by a link, and not written to."""
    for name in ("Security/a.md", "Security/deep/b.md", "Securities.md", "Diary.md"):
        (vault_dir / name).parent.mkdir(parents=True, exist_ok=True)
        (vault_dir / name).write_text("x")
    vault = Vault(vault_dir, excluded=["Security", "diary.md", "notes/"])
    names = [path.relative_to(vault.root).as_posix() for path in vault.iter_notes()]
    assert names == ["Securities.md", "inbox/a.md", "top.md"]
    for given in ("Security/a.md", "security/a.md", "inbox/../Security/a.md", "Diary.md"):
        assert vault.locate(given) is None
    try:
        (vault_dir / "link.md").symlink_to(vault_dir / "Security" / "a.md")
    except OSError:
        return
    assert vault.locate("link.md") is None
    with pytest.raises(PathEscapeError, match="excluded"):
        vault.create_unique("Security/new", "x.md", "x")
    audited = {path.name for path in vault.iter_all_text()}
    assert "b.md" in audited, "the owner's audit still looks there: the folder syncs"


def test_excluded_without_md_and_with_backslashes(vault_dir):
    """``Journal/Private`` hides the note; a Windows spelling means the same."""
    (vault_dir / "Journal").mkdir()
    (vault_dir / "Journal" / "Private.md").write_text("x")
    (vault_dir / "Private").mkdir()
    (vault_dir / "Private" / "deep.md").write_text("x")
    vault = Vault(vault_dir, excluded=["Journal/Private", "Private\\deep.md"])
    shown = {path.relative_to(vault_dir).as_posix() for path in vault.iter_notes()}
    assert "Journal/Private.md" not in shown
    assert "Private/deep.md" not in shown
    assert vault.excluded_missing() == []
    assert Vault(vault_dir, excluded=["Secruity", "notes"]).excluded_missing() == ["Secruity"]
