"""``weft audit`` points at secrets in existing notes without showing or changing them."""

import json
import os
import subprocess
import sys

import pytest

from weft.audit import audit, describe, match_lines
from weft.cli import main
from weft.reading import MAX_NOTE_BYTES
from weft.scrub import scrub
from weft.vault import Vault


@pytest.fixture(name="leaky_vault")
def _leaky_vault(tmp_path):
    """A vault with one clean note and several that need a look."""
    root = tmp_path / "vault"
    (root / ".trash").mkdir(parents=True)
    (root / "clean.md").write_text("# Nothing here\n", encoding="utf-8")
    (root / "keys.md").write_text(
        "---\nsource: x\n---\n\nintro\nDB_PASSWORD=hunter2fake\n\nmail bob@example.com\n"
        "pw: \nDB_PASSWORD=hunter3fake\n",
        encoding="utf-8",
    )
    (root / ".trash" / "old.md").write_text("密码：abc12345fake\n", encoding="utf-8")
    (root / "bob@example.com.md").write_text("hi\n", encoding="utf-8")
    (root / "utf16.md").write_text("secret", encoding="utf-16")
    (root / "notes.txt").write_text("DB_PASSWORD=hunter2fake", encoding="utf-8")
    return root


def test_findings_name_the_category_and_line(leaky_vault):
    """Every kind of finding, hidden folders included, clean notes left out."""
    found = {f.path: f for f in audit(Vault(leaky_vault))}
    assert set(found) == {"keys.md", ".trash/old.md", "bob@example.com.md", "utf16.md", "notes.txt"}
    assert dict(found["keys.md"].lines) == {"credential": (6, 10), "email": (8,)}
    assert found["bob@example.com.md"].in_name == ("email",)
    assert "UTF-8" in found["utf16.md"].not_read


def test_a_file_too_big_to_check_is_reported(leaky_vault):
    """Not checked is not the same as clean, so it must show up."""
    (leaky_vault / "big.md").write_bytes(b"a" * (MAX_NOTE_BYTES + 1))
    assert "NOT CHECKED" in next(
        describe(f, ()) for f in audit(Vault(leaky_vault)) if f.path == "big.md"
    )


def test_text_redacted_earlier_is_not_a_finding(tmp_path):
    """A note Weft captured and scrubbed is clean, whatever its markers say."""
    (tmp_path / "a.md").write_text("x\n[REDACTED:email] and\n[REDACTED:credential]\n")
    assert not list(audit(Vault(tmp_path)))


def test_lines_after_an_old_marker_and_a_multi_line_secret():
    """Lines stay right when a span covers several lines."""
    raw = (
        "[REDACTED:email]\n-----BEGIN PRIVATE KEY-----\nMIIfake\n-----END PRIVATE KEY-----\n"
        "after\nmail a@b.com\n"
    )
    assert match_lines(raw, scrub(raw).scrubbed_text) == {"credential": [2], "email": [6]}


def test_command_shows_no_secret_and_changes_nothing(leaky_vault, capsys):
    """The default output is safe to paste; --show-paths is for the owner's eyes."""
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in leaky_vault.rglob("*.md")}
    assert main(["audit", "--vault", str(leaky_vault)]) == 2
    output = "".join(capsys.readouterr())
    for secret in ("hunter2fake", "hunter3fake", "abc12345fake", "bob@example.com"):
        assert secret not in output
    assert "keys.md: credential x 2 (line 6, 10); email x 1 (line 8)" in output

    assert main(["audit", "--vault", str(leaky_vault), "--show-paths"]) == 2
    assert "bob@example.com.md" in capsys.readouterr().out
    after = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in leaky_vault.rglob("*.md")}
    assert before == after


def test_names_are_checked_one_by_one(tmp_path, capsys):
    """A number that is a whole folder or file name is not part of a link."""
    for shown in ("People/4155550132.md", "People/4155550133/a.md", "4111111111111111/a.md"):
        (tmp_path / shown).parent.mkdir(exist_ok=True, parents=True)
        (tmp_path / shown).write_text("hi")
    assert main(["audit", "--vault", str(tmp_path)]) == 2
    out = capsys.readouterr().out
    assert out.count("in the file name") == 3
    assert "41555" not in out and "41111" not in out


def test_what_could_not_be_checked_is_listed(tmp_path):
    """Silence would read as "clean"."""
    root = tmp_path / "vault"
    (root / "locked").mkdir(parents=True)
    (root / "a.md").write_text("fine")
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside.md").write_text("mail a@b.com")
    try:
        (root / "folder-link").symlink_to(tmp_path / "outside")
        (root / "note-link.md").symlink_to(tmp_path / "outside.md")
        (root / "inside.md").symlink_to(root / "a.md")
    except OSError:
        pytest.skip("no symlinks here")
    findings = {f.path: f.not_read for f in audit(Vault(root))}
    assert set(findings) == {"folder-link", "note-link.md"}
    assert all("leaves the vault" in reason for reason in findings.values())  # listed, not read

    (root / "locked").chmod(0)
    if os.access(root / "locked", os.R_OK):
        return  # running as root, or on Windows: the folder still opens
    try:
        assert "locked" in {f.path for f in audit(Vault(root))}
    finally:
        (root / "locked").chmod(0o700)


def test_a_folder_that_cannot_be_opened_is_reported(tmp_path, monkeypatch):
    """The same as above without needing a permission the test user lacks."""
    real_walk = type(tmp_path).walk

    def walk(self, on_error=None, **kwargs):
        if on_error:
            on_error(PermissionError(13, "denied", str(self / "locked")))
        return real_walk(self, on_error=on_error, **kwargs)

    monkeypatch.setattr(type(tmp_path), "walk", walk)
    assert [f.path for f in audit(Vault(tmp_path))] == ["locked"]


def test_report_survives_a_terminal_without_unicode(tmp_path):
    """Redirected output on Windows can't hold a Chinese file name."""
    (tmp_path / "密码本.md").write_text("mail a@b.com", encoding="utf-8")
    (tmp_path / "zz.md").write_text("mail a@b.com", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "weft", "audit", "--vault", str(tmp_path)],
        env={**os.environ, "PYTHONIOENCODING": "cp1252"}, capture_output=True, check=False,
    )  # fmt: skip
    assert result.returncode == 2
    assert b"zz.md" in result.stdout


def test_lines_stay_right_after_invisible_characters(tmp_path):
    """The scrubber drops zero-width characters; the line count must not slip."""
    (tmp_path / "a.md").write_text("a\u200bb\nmail a@b.com\nx\nmail c@d.com\n", encoding="utf-8")
    assert next(audit(Vault(tmp_path))).lines == (("email", (2, 4)),)


def test_two_private_keys_in_a_row():
    """The second key is reported at its own line, not inside the first."""
    key = "-----BEGIN PRIVATE KEY-----\nMII\n\nfake\n-----END PRIVATE KEY-----\n"
    raw = key + key
    assert match_lines(raw, scrub(raw).scrubbed_text) == {"credential": [1, 6]}


def test_clean_vault_exits_zero(tmp_path, capsys):
    """Nothing on stdout when there is nothing to look at."""
    (tmp_path / "a.md").write_text("fine")
    assert main(["audit", "--vault", str(tmp_path)]) == 0
    assert capsys.readouterr().out == ""


def test_terminal_escapes_in_a_file_name_are_not_printed(tmp_path):
    """A crafted name must not be able to drive the owner's terminal."""
    (tmp_path / "a\x1b[2Jb.md").write_text("mail a@b.com")
    line = describe(next(audit(Vault(tmp_path))), (), show_path=True)
    assert line.isprintable()


def test_text_files_beyond_notes_are_checked(tmp_path, capsys):
    """A plugin's data.json or a stray .env syncs too, and can hold a key."""
    (tmp_path / ".obsidian" / "plugins" / "x").mkdir(parents=True)
    (tmp_path / ".obsidian" / "plugins" / "x" / "data.json").write_text(
        '{"api_key": "abcdefgh12345678"}'
    )
    (tmp_path / ".env").write_text("DB_PASSWORD=hunter2fake\n")
    (tmp_path / "board.canvas").write_text('{"text": "mail bob@example.com"}')
    (tmp_path / "photo.png").write_bytes(b"DB_PASSWORD=hunter2fake")
    assert main(["audit", "--vault", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert "data.json" in captured.out and ".env" in captured.out
    assert "board.canvas" in captured.out and "photo.png" not in captured.out
    assert "hunter2fake" not in captured.out + captured.err
    assert "3 text file(s) checked" in captured.err


def test_audit_json_is_machine_readable_and_still_scrubbed(leaky_vault, capsys):
    """--json gives a script the same report, with no secret in it."""
    assert main(["audit", "--vault", str(leaky_vault), "--json"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["checked"] >= 5
    assert report["files_to_look_at"] == len(report["findings"])
    paths = {finding["path"] for finding in report["findings"]}
    assert "keys.md" in paths and "bob@example.com.md" not in paths
    assert "hunter2fake" not in json.dumps(report)


def test_a_broken_link_is_listed_as_not_checked(tmp_path):
    """Silence about a dangling link would read as "checked"."""
    try:
        (tmp_path / "gone.md").symlink_to(tmp_path / "missing.md")
    except OSError:
        pytest.skip("no symlinks here")
    findings = {f.path: f.not_read for f in audit(Vault(tmp_path))}
    assert findings == {"gone.md": "a broken link"}
