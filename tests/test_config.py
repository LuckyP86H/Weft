"""Vault resolution: the --vault flag > env var > config file precedence."""

import json
import os

import pytest

from weft.config import (
    ConfigError,
    add_excluded,
    add_redact_terms,
    read_excluded,
    read_inbox_dir,
    read_redact_terms,
    remove_excluded,
    remove_redact_terms,
    resolve_vault,
    save_inbox_dir,
    save_vault_path,
    user_config_path,
)


def test_cli_flag_wins_over_env_and_file(tmp_path):
    """The CLI flag beats the env var and the config file."""
    cli, env_dir, file_dir = (tmp_path / n for n in ("cli", "env", "file"))
    for d in (cli, env_dir, file_dir):
        d.mkdir()
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"vault_path": str(file_dir)}))

    got = resolve_vault(str(cli), {"WEFT_VAULT": str(env_dir)}, cfg)

    assert got.path == cli.resolve()
    assert got.source == "--vault flag"


def test_env_wins_over_file(tmp_path):
    """The env var beats the config file."""
    env_dir, file_dir = tmp_path / "env", tmp_path / "file"
    env_dir.mkdir()
    file_dir.mkdir()
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"vault_path": str(file_dir)}))

    got = resolve_vault(None, {"WEFT_VAULT": str(env_dir)}, cfg)

    assert got.path == env_dir.resolve()
    assert "WEFT_VAULT" in got.source


def test_falls_back_to_config_file(tmp_path):
    """The config file is used when nothing else is set."""
    vault = tmp_path / "v"
    vault.mkdir()
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"vault_path": str(vault)}))

    assert resolve_vault(None, {}, cfg).path == vault.resolve()


def test_nothing_configured_explains_how_to_fix(tmp_path):
    """No vault anywhere: the error explains how to fix it."""
    with pytest.raises(ConfigError, match="set-vault"):
        resolve_vault(None, {}, tmp_path / "missing.json")


def test_stale_path_after_moving_machines_is_a_clear_error(tmp_path):
    """A config path that no longer exists is a clear error, not a guess."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"vault_path": "/old/laptop/Vault"}))

    with pytest.raises(ConfigError, match="not a directory"):
        resolve_vault(None, {}, cfg)


def test_tilde_is_expanded(tmp_path, monkeypatch):
    """~/ paths are expanded before validation."""
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "Vault").mkdir()

    got = resolve_vault("~/Vault", {}, tmp_path / "none.json")

    assert got.path == (tmp_path / "Vault").resolve()


def test_save_vault_path_round_trips_and_keeps_other_keys(tmp_path):
    """Saving the vault keeps other config keys and reads back."""
    vault = tmp_path / "v"
    vault.mkdir()
    cfg = tmp_path / "nested" / "config.json"
    cfg.parent.mkdir()
    cfg.write_text(json.dumps({"other": 1}))

    save_vault_path(cfg, vault)

    assert json.loads(cfg.read_text()) == {"other": 1, "vault_path": str(vault.resolve())}


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
@pytest.mark.parametrize("existing", [False, True])
def test_config_file_is_private_to_the_user(tmp_path, existing):
    """The file is written with mode 0600, even if it was readable by others before."""
    cfg = tmp_path / "config.json"
    if existing:
        cfg.write_text("{}")
        cfg.chmod(0o644)

    save_inbox_dir(cfg, "Inbox")

    assert cfg.stat().st_mode & 0o777 == 0o600


def test_unknown_config_key_is_refused_by_name(tmp_path):
    """A misspelled key is reported, not ignored; its value is not repeated."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"vault_path": str(tmp_path), "inbox": "My Inbox"}))
    for read in (read_inbox_dir, lambda path: resolve_vault(None, {}, path)):
        with pytest.raises(ConfigError, match="unknown key: 'inbox'") as caught:
            read(cfg)
        assert "My Inbox" not in str(caught.value)


def test_save_refuses_nonexistent_vault(tmp_path):
    """Refuse to save a vault path that isn't a directory."""
    with pytest.raises(ConfigError):
        save_vault_path(tmp_path / "config.json", tmp_path / "nope")
    assert not (tmp_path / "config.json").exists()


def test_corrupt_config_file_is_reported(tmp_path):
    """A corrupt config file is reported, not silently ignored."""
    cfg = tmp_path / "config.json"
    cfg.write_text("{not json")
    with pytest.raises(ConfigError, match="not valid JSON"):
        resolve_vault(None, {}, cfg)


def test_user_config_path_override_and_xdg(tmp_path):
    """WEFT_CONFIG overrides; otherwise XDG_CONFIG_HOME is honored."""
    assert user_config_path({"WEFT_CONFIG": "~/x.json"}).name == "x.json"
    got = user_config_path({"XDG_CONFIG_HOME": str(tmp_path)})
    assert got == tmp_path / "weft" / "config.json"


def test_config_path_named_by_env_must_exist_when_asked(tmp_path):
    """A WEFT_CONFIG typo is an error for serve; the default file may be absent."""
    missing = {"WEFT_CONFIG": str(tmp_path / "typo.json")}
    assert user_config_path(missing) == tmp_path / "typo.json"
    with pytest.raises(ConfigError, match="typo.json"):
        user_config_path(missing, must_exist=True)
    user_config_path({"XDG_CONFIG_HOME": str(tmp_path)}, must_exist=True)


def test_inbox_dir_is_unset_by_default(tmp_path):
    """No inbox_dir saved means None, so the caller picks the default."""
    assert read_inbox_dir(tmp_path / "missing.json") is None


@pytest.mark.parametrize(
    ("given", "stored"),
    [
        ("Inbox & Thoughts", "Inbox & Thoughts"),
        ("Inbox & Thoughts/", "Inbox & Thoughts"),
        ("  notes/inbox ", "notes/inbox"),
    ],
)
def test_save_inbox_dir_round_trips_and_keeps_other_keys(tmp_path, given, stored):
    """Saving the inbox keeps the vault path and reads back normalized."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"vault_path": "/v"}))

    assert save_inbox_dir(cfg, given) == stored

    assert json.loads(cfg.read_text()) == {"vault_path": "/v", "inbox_dir": stored}
    assert read_inbox_dir(cfg) == stored


@pytest.mark.parametrize("bad", ["", "  ", ".", "/abs/inbox", "../outside", "a/../../b"])
def test_save_inbox_dir_refuses_paths_outside_the_vault(tmp_path, bad):
    """The inbox must be a folder inside the vault; nothing is saved otherwise."""
    with pytest.raises(ConfigError, match="inside the vault"):
        save_inbox_dir(tmp_path / "config.json", bad)
    assert not (tmp_path / "config.json").exists()


@pytest.mark.parametrize("hidden", [".obsidian", ".git/x", ".trash", "notes/.drafts", " .inbox "])
def test_hidden_inbox_is_refused(tmp_path, hidden):
    """Search skips hidden folders, so captures there would be lost."""
    cfg = tmp_path / "config.json"
    with pytest.raises(ConfigError, match="hidden"):
        save_inbox_dir(cfg, hidden)
    assert not cfg.exists()
    cfg.write_text(json.dumps({"inbox_dir": hidden}))
    with pytest.raises(ConfigError, match="hidden"):
        read_inbox_dir(cfg)


def test_bad_inbox_dir_in_config_file_is_reported(tmp_path):
    """A hand-edited inbox_dir that escapes the vault is an error, not ignored."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"inbox_dir": "../outside"}))
    with pytest.raises(ConfigError, match="inside the vault"):
        read_inbox_dir(cfg)


@pytest.mark.parametrize(
    "data",
    [{"vault_path": 123}, {"vault_path": ""}, {"vault_path": None}, {"inbox_dir": ["Inbox"]}],
)
def test_a_setting_of_the_wrong_type_is_refused_by_name(tmp_path, data):
    """A hand-edited config with a number or a list is an error, not a path."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps(data))
    with pytest.raises(ConfigError, match="must be a non-empty string"):
        read_inbox_dir(cfg)


def test_empty_env_and_flag_are_refused_not_ignored(tmp_path):
    """Set-but-empty is a typo; falling back would drop the setting silently."""
    with pytest.raises(ConfigError, match="WEFT_CONFIG is set but empty"):
        user_config_path({"WEFT_CONFIG": "  "})
    with pytest.raises(ConfigError, match="WEFT_VAULT is set but empty"):
        resolve_vault(None, {"WEFT_VAULT": ""}, tmp_path / "missing.json")
    with pytest.raises(ConfigError, match="--vault was given an empty"):
        resolve_vault("", {}, tmp_path / "missing.json")


def test_unreadable_config_is_one_clear_error(tmp_path):
    """A directory where the config file should be is reported, not a crash."""
    with pytest.raises(ConfigError, match="cannot be read"):
        resolve_vault(None, {}, tmp_path)


def test_saving_replaces_a_symlink_instead_of_following_it(tmp_path):
    """Saving must never chmod or overwrite whatever the config path points at."""
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text("{}")
    elsewhere.chmod(0o644)
    cfg = tmp_path / "config.json"
    try:
        cfg.symlink_to(elsewhere)
    except OSError:
        pytest.skip("no symlinks here")
    save_inbox_dir(cfg, "Inbox")
    assert elsewhere.read_text() == "{}"
    assert elsewhere.stat().st_mode & 0o777 == 0o644
    assert not cfg.is_symlink()
    assert read_inbox_dir(cfg) == "Inbox"


def test_terms_are_added_once_and_removed(tmp_path):
    """Case and spacing don't make a second entry; other settings stay."""
    cfg = tmp_path / "config.json"
    save_inbox_dir(cfg, "in")
    assert add_redact_terms(cfg, ["Project  Falcon", "星火计划"]) == 2
    assert add_redact_terms(cfg, ["project falcon", "Acme"]) == 3
    assert read_redact_terms(cfg) == ("Project Falcon", "星火计划", "Acme")
    assert "星火计划" in cfg.read_text(encoding="utf-8"), "readable when edited by hand"
    assert remove_redact_terms(cfg, ["ACME"]) == 2
    assert read_inbox_dir(cfg) == "in"


def test_excluded_paths_are_added_and_removed(tmp_path):
    """A slash at the end is how a shell completes a folder."""
    cfg = tmp_path / "config.json"
    assert add_excluded(cfg, ["Security/", "Journal/Private.md", "security"]) == [
        "Security",
        "Journal/Private.md",
    ]
    assert remove_excluded(cfg, ["Security"]) == ["Journal/Private.md"]
    assert read_excluded(cfg) == ("Journal/Private.md",)


@pytest.mark.parametrize("change", [remove_redact_terms, remove_excluded])
def test_removing_what_is_not_there_changes_nothing(tmp_path, change):
    """A typo must not look like success, and the message must not repeat a term."""
    cfg = tmp_path / "config.json"
    add_redact_terms(cfg, ["falcon"])
    add_excluded(cfg, ["falcon"])
    before = cfg.read_text(encoding="utf-8")
    with pytest.raises(ConfigError, match="1 of these") as refused:
        change(cfg, ["falcon", "falkon"])
    assert "falkon" not in str(refused.value)
    assert cfg.read_text(encoding="utf-8") == before


@pytest.mark.parametrize("path", ["", ".", "..", "../x", "a/../b", "/etc"])
def test_an_excluded_path_must_be_inside_the_vault(tmp_path, path):
    """Anything else would exclude nothing, without a word."""
    with pytest.raises(ConfigError, match="inside the vault"):
        add_excluded(tmp_path / "config.json", [path])


@pytest.mark.parametrize("stored", ["falcon", ["falcon", 1], {"falcon": 1}, None, ["-"]])
def test_a_broken_terms_list_stops_weft_without_quoting_it(tmp_path, stored):
    """Serving without the terms would be worse than not serving."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"redact_terms": stored}))
    with pytest.raises(ConfigError) as refused:
        read_redact_terms(cfg)
    assert "falcon" not in str(refused.value)


def test_a_hand_edited_list_is_normalised_on_the_next_write(tmp_path):
    """Duplicates and odd spacing must not survive, or removal by name fails."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"redact_terms": ["Project  Falcon", "project falcon"],
                               "excluded": ["Security/", "security"]}))
    assert add_redact_terms(cfg, ["Acme"]) == 2
    assert read_redact_terms(cfg) == ("Project Falcon", "Acme")
    assert remove_excluded(cfg, ["Security"]) == []
