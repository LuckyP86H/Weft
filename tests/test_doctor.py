"""``weft doctor``: each setup mistake is named, with what to do about it."""

import json
import os
from datetime import datetime, timezone

import pytest

from weft import doctor
from weft.capture import capture
from weft.cli import main
from weft.config import add_excluded, add_redact_terms, save_inbox_dir, save_vault_path
from weft.vault import Vault


def _run(config, env=None):
    return [(check.status, check.text) for check in doctor.run_checks(env or {}, config)][1:]


@pytest.fixture(name="config")
def _config(tmp_path, vault_dir):
    path = tmp_path / "config.json"
    save_vault_path(path, vault_dir)
    return path


def test_a_good_setup_has_no_warnings(config, vault_dir):
    """Vault, inbox, notes and captures, each in one line."""
    capture(Vault(vault_dir), "第一条", "thought", now=datetime(2026, 12, 31, tzinfo=timezone.utc))
    before = sorted(vault_dir.rglob("*"))
    checks = _run(config)
    assert {status for status, _ in checks} == {"ok"}
    text = "\n".join(text for _, text in checks)
    assert str(vault_dir.resolve()) in text
    assert "Inbox: inbox/" in text
    assert "Notes Weft can see: 4" in text
    assert "1 note(s) on 1 day(s), 1 with Chinese text" in text
    assert sorted(vault_dir.rglob("*")) == before, "doctor writes nothing"


def test_no_vault_is_a_problem_and_ends_the_checks(tmp_path):
    """Nothing below it can be checked."""
    [(status, text)] = _run(tmp_path / "none.json")
    assert status == "problem"
    assert "weft config set-vault" in text


def test_what_looks_wrong_is_a_warning(config, vault_dir):
    """Not the vault itself, a setting only this terminal has, a withheld note."""
    (vault_dir / ".obsidian" / "plugin-note.md").unlink()
    (vault_dir / ".obsidian").rmdir()
    (vault_dir / "eve@acme.com.md").write_text("x")
    warnings = [text for status, text in _run(config, {"WEFT_VAULT": str(vault_dir)})
                if status == "warning"]  # fmt: skip
    expected = ("WEFT_VAULT is set", "no .obsidian", "1 of them")
    for part, warning in zip(expected, warnings, strict=True):
        assert part in warning


def test_an_inbox_that_cannot_take_a_note_is_a_problem(config, vault_dir):
    """A file in the way; then a folder that is not there yet, which is fine."""
    save_inbox_dir(config, "readme.txt")
    assert [text for status, text in _run(config) if status == "problem"] == [
        "Inbox readme.txt/: The inbox folder is blocked by a file. "
        "Pick another: weft config set-inbox"
    ]
    save_inbox_dir(config, "new/inbox")
    assert ("ok", "Inbox: new/inbox/ (the first capture creates it)") in _run(config)
    assert not (vault_dir / "new").exists()


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root may write anywhere"
)
def test_a_read_only_inbox_is_a_problem(config, vault_dir):
    """Found here, not at the first capture."""
    (vault_dir / "inbox").chmod(0o500)
    try:
        assert any("no permission" in text for _, text in _run(config))
    finally:
        (vault_dir / "inbox").chmod(0o700)


@pytest.mark.parametrize(
    ("version", "status"), [((3, 15, 3, "final", 0), "ok"), ((3, 15, 0, "beta", 4), "warning")]
)
def test_a_beta_python_is_pointed_out(version, status):
    """It is easy to keep one from before the release without noticing."""
    assert doctor.check_python(version).status == status


def test_the_client_command_has_the_full_path(tmp_path):
    """And is quoted, so a folder with a space in its name works when pasted."""
    folder = tmp_path / "my tools"
    folder.mkdir()
    python = str(folder / "python")
    assert doctor.server_command(python) == [python, "-m", "weft", "serve"]
    (folder / "weft").write_text("")
    assert doctor.server_command(python) == [python, "-m", "weft", "serve"], "not executable"
    (folder / "weft").chmod(0o755)
    command = doctor.server_command(python)
    assert command == [str(folder / "weft"), "serve"]
    shown = doctor.client_setup(command).splitlines()
    assert shown[1].endswith(f"weft -- '{folder / 'weft'}' serve")
    assert json.loads(shown[-1])["mcpServers"]["weft"]["command"] == command[0]


def test_exit_code_and_output(config, tmp_path, monkeypatch, capsys):
    """0 and something to paste when Weft can serve; 1 and no more when it can't."""
    monkeypatch.delenv("WEFT_VAULT", raising=False)
    monkeypatch.setenv("WEFT_CONFIG", str(config))
    assert main(["doctor"]) == 0
    assert "claude mcp add" in capsys.readouterr().out
    (tmp_path / "config.json").write_text("{}")
    assert main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "PROBLEM  No vault configured" in out
    assert "claude mcp add" not in out


def test_privacy_settings_are_checked(config, vault_dir):
    """Terms are counted, never shown; a path that is not there is likely a typo."""
    add_redact_terms(config, ["Falcon"])
    add_excluded(config, ["notes", "Secruity"])
    (vault_dir / "falcon plan.md").write_text("x")
    checks = _run(config)
    assert ("ok", "Your own redact_terms: 1") in checks
    assert ("ok", "Left out: notes, Secruity") in checks
    warnings = [text for status, text in checks if status == "warning"]
    assert "Secruity" in warnings[0]
    assert "1 of them left out" in warnings[1]
    assert not any("alcon" in text for _, text in checks)


@pytest.mark.parametrize("command", ["doctor", "serve"])
@pytest.mark.parametrize(("setting", "value"), [("term", "falcon"), ("excluded", "falcon notes")])
def test_an_inbox_the_agent_may_not_see_is_refused(
    config, monkeypatch, capsys, command, setting, value
):  # pylint: disable=too-many-arguments,too-many-positional-arguments
    """Captures there would give the term away, or be lost to search."""
    monkeypatch.delenv("WEFT_VAULT", raising=False)
    monkeypatch.setenv("WEFT_CONFIG", str(config))
    save_inbox_dir(config, "Falcon notes/in")
    (add_redact_terms if setting == "term" else add_excluded)(config, [value])
    assert main([command]) == 1
    printed = capsys.readouterr()
    assert "notes/in/: " in printed.out + printed.err or " .../: " in printed.out + printed.err
    if setting == "term":
        assert "alcon" not in printed.out + printed.err


def test_setup_carries_terminal_only_settings():
    """Pasted setup must serve the same vault with the same privacy settings."""
    env = {"WEFT_VAULT": "/my vault", "WEFT_CONFIG": "/c.json"}
    shown = doctor.client_setup(["/x/weft", "serve"], env)
    assert "-e 'WEFT_VAULT=/my vault'" in shown
    desktop = json.loads(shown.splitlines()[-1])["mcpServers"]["weft"]
    assert desktop["env"] == {"WEFT_VAULT": "/my vault", "WEFT_CONFIG": "/c.json"}


def test_excluded_name_holding_a_term_is_not_printed(config, vault_dir):
    """Doctor output may be pasted somewhere: terms are counted, not shown."""
    (vault_dir / "Falcon plans").mkdir()
    add_redact_terms(config, ["Falcon"])
    add_excluded(config, ["Falcon plans"])
    text = "\n".join(text for _, text in _run(config))
    assert "alcon" not in text
    assert "Left out: [REDACTED:term] plans" in text


def test_pasted_settings_are_full_paths(config, vault_dir, monkeypatch, capsys):
    """The app starts the server somewhere else, where a relative path means nothing."""
    monkeypatch.chdir(config.parent)
    monkeypatch.setenv("WEFT_CONFIG", config.name)
    monkeypatch.setenv("WEFT_VAULT", vault_dir.name)
    assert main(["doctor"]) == 0
    pasted = json.loads(capsys.readouterr().out.splitlines()[-1])["mcpServers"]["weft"]["env"]
    assert pasted == {
        "WEFT_CONFIG": str(config.resolve()),
        "WEFT_VAULT": str(vault_dir.resolve()),
    }
