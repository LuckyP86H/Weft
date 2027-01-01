"""End to end: launch `weft serve` as a real subprocess and speak MCP over stdio.

This is the same path Claude Code / Claude Desktop use, so it proves the
vault location is picked up from each configuration channel.
"""

import io
import json
import os
import subprocess
import sys

import pytest
from mcp import Client, StdioServerParameters

from weft.cli import main


def _params(*extra_args, env=None):
    # The MCP SDK only inherits a safe allowlist of env vars (HOME, PATH, ...),
    # not PYTHONPATH. When tests run from source (not installed), the
    # subprocess needs PYTHONPATH to import weft.
    base_env = {}
    if "PYTHONPATH" in os.environ:
        base_env["PYTHONPATH"] = os.environ["PYTHONPATH"]
    if env:
        base_env.update(env)
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "weft", "serve", *extra_args],
        env=base_env or None,
    )


async def _vault_root(params):
    async with Client(params) as client:
        result = await client.call_tool("weft_vault_info", {})
    return result.structured_content["root"]


async def test_serve_with_vault_flag(vault_dir):
    """The --vault flag reaches the server over real stdio."""
    assert await _vault_root(_params("--vault", str(vault_dir))) == str(vault_dir.resolve())


async def test_serve_with_env_var(vault_dir, tmp_path):
    """The WEFT_VAULT env var reaches the server over real stdio."""
    # NOTE: env replaces (not extends) the subprocess environment;
    # sys.executable must stay absolute or the child won't start.
    env = {"WEFT_VAULT": str(vault_dir), "XDG_CONFIG_HOME": str(tmp_path)}
    assert await _vault_root(_params(env=env)) == str(vault_dir.resolve())


def test_config_set_vault_then_show(vault_dir, tmp_path, monkeypatch, capsys):
    """set-vault persists the path, and show reads it back."""
    monkeypatch.setenv("WEFT_CONFIG", str(tmp_path / "cfg.json"))
    monkeypatch.delenv("WEFT_VAULT", raising=False)

    assert main(["config", "set-vault", str(vault_dir)]) == 0
    assert main(["config", "show"]) == 0

    assert str(vault_dir.resolve()) in capsys.readouterr().out


def test_serve_without_config_fails_fast_with_help(tmp_path, monkeypatch, capsys):
    """No vault configured: fail fast with a helpful message."""
    monkeypatch.delenv("WEFT_CONFIG", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.delenv("WEFT_VAULT", raising=False)

    assert main(["serve"]) == 1
    assert "No vault configured" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("config", "message"),
    [
        (None, "does not exist"),
        ({"inbox": "Inbox"}, "unknown key: 'inbox'"),
        ({"inbox_dir": ".obsidian"}, "hidden"),
    ],
)
def test_serve_refuses_a_bad_config_file(vault_dir, monkeypatch, capsys, config, message):
    """A bad config stops startup even when --vault says where the vault is."""
    cfg = vault_dir.parent / "cfg.json"
    if config is not None:
        cfg.write_text(json.dumps(config))
    monkeypatch.setenv("WEFT_CONFIG", str(cfg))

    assert main(["serve", "--vault", str(vault_dir)]) == 1
    assert message in capsys.readouterr().err


def test_config_set_inbox_then_show(vault_dir, tmp_path, monkeypatch, capsys):
    """set-inbox persists the folder, and show reports where captures go."""
    monkeypatch.setenv("WEFT_CONFIG", str(tmp_path / "cfg.json"))
    monkeypatch.delenv("WEFT_VAULT", raising=False)

    assert main(["config", "set-vault", str(vault_dir)]) == 0
    assert main(["config", "set-inbox", "Inbox & Thoughts"]) == 0
    assert main(["config", "show"]) == 0

    assert "captures go to Inbox & Thoughts/" in capsys.readouterr().out


def test_config_set_inbox_rejects_escapes(tmp_path, monkeypatch, capsys):
    """A folder outside the vault is refused with a clear message."""
    monkeypatch.setenv("WEFT_CONFIG", str(tmp_path / "cfg.json"))

    assert main(["config", "set-inbox", "../outside"]) == 1
    assert "inside the vault" in capsys.readouterr().err


async def test_serve_captures_into_the_configured_inbox(vault_dir, tmp_path):
    """The saved inbox_dir reaches the real server: captures land there."""
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"vault_path": str(vault_dir), "inbox_dir": "Inbox & Thoughts"}))
    env = {"WEFT_CONFIG": str(cfg)}
    async with Client(_params(env=env)) as client:
        result = await client.call_tool(
            "weft_capture", {"text": "a thought", "source_type": "thought"}
        )
    assert result.structured_content["note_path"].startswith("Inbox & Thoughts/")


SECRET = "hunter2-do-not-repeat"

# (tool, arguments, the problem the reply must name; "" for a call that works)
RAW_CALLS = [
    ("weft_vault_info", {}, ""),
    ("weft_vault_info", {"path": SECRET}, "unknown argument 'path'. Valid arguments: none"),
    ("weft_scrub", {"text": SECRET}, ""),
    ("weft_scrub", {"text": [SECRET]}, "text: Input should be a valid string"),
    ("weft_scrub", {"text": "x", "txt": SECRET}, "unknown argument 'txt'"),
    ("weft_search", {"query": SECRET}, ""),
    ("weft_search", {"query": "x", "limit": SECRET}, "limit: Input should be a valid integer"),
    ("weft_search", {"query": "x", "folder": SECRET}, "unknown argument 'folder'"),
    ("weft_suggest_links", {"text": SECRET}, ""),
    ("weft_suggest_links", {"note_path": "notes/b"}, ""),
    ("weft_suggest_links", {"note_path": SECRET}, "No markdown note at"),
    ("weft_suggest_links", {"note": SECRET}, "unknown argument 'note'"),
    ("weft_capture", {"text": SECRET, "source_type": "thought", "dry_run": True}, ""),
    ("weft_capture", {"text": SECRET, "source_type": "thought"}, ""),
    ("weft_capture", {"text": "x", "source_type": SECRET}, "source_type: Input should be"),
    ("weft_capture", {"text": "x", "source_type": "thought", "hub": SECRET}, "existing note"),
    (
        "weft_capture",
        {"text": SECRET, "source_type": "thought", "dryrun": True},
        "unknown argument 'dryrun'",
    ),
]


def _raw_session(vault_dir, calls):
    """Send each tool call over the pipes. Returns the replies, extra stdout, and stderr."""
    init = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    }
    requests = [("initialize", init)]
    requests += [("tools/call", {"name": tool, "arguments": args}) for tool, args in calls]
    env = {k: v for k, v in os.environ.items() if not k.startswith("WEFT_")}
    env["XDG_CONFIG_HOME"] = str(vault_dir.parent)
    replies = []
    with subprocess.Popen(
        [sys.executable, "-m", "weft", "serve", "--vault", str(vault_dir)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        env=env,
    ) as server:
        for number, (method, params) in enumerate(requests):
            message = {"jsonrpc": "2.0", "id": number, "method": method, "params": params}
            server.stdin.write(json.dumps(message) + "\n")
            server.stdin.flush()
            replies.append(json.loads(server.stdout.readline()))
            if method == "initialize":
                server.stdin.write('{"jsonrpc": "2.0", "method": "notifications/initialized"}\n')
        rest, stderr = server.communicate(timeout=30)
    assert [reply["id"] for reply in replies] == list(range(len(requests)))
    return replies[1:], rest, stderr


def test_raw_session_keeps_stdout_clean_and_values_off_stderr(vault_dir):
    """Every tool, good and bad calls, read off the pipes with no client in between."""
    replies, rest, stderr = _raw_session(vault_dir, [call[:2] for call in RAW_CALLS])

    assert rest == ""
    for (tool, arguments, problem), reply in zip(RAW_CALLS, replies, strict=True):
        text = reply["result"]["content"][0]["text"] if reply["result"]["content"] else ""
        assert reply["result"].get("isError", False) is bool(problem), (tool, arguments)
        assert problem in text
        if "unknown argument" in problem or "Input should be" in problem:
            assert SECRET not in text
    assert "serving vault" in stderr
    assert SECRET not in stderr
    assert len(list((vault_dir / "inbox").iterdir())) == 2  # a.md and the one real capture


def test_config_terms_and_exclusions(vault_dir, tmp_path, monkeypatch, capsys):
    """Set from the command line; show counts the terms and prints them only when asked."""
    monkeypatch.setenv("WEFT_CONFIG", str(tmp_path / "cfg.json"))
    monkeypatch.delenv("WEFT_VAULT", raising=False)
    monkeypatch.setattr("sys.stdin", io.StringIO("Project Falcon\n\n星火计划\n"))
    assert main(["config", "set-vault", str(vault_dir)]) == 0
    assert main(["config", "add-term"]) == 0
    assert main(["config", "add-term", "Acme", "Globex"]) == 0
    assert main(["config", "remove-term", "globex"]) == 0
    assert main(["config", "exclude", "notes", "top.md"]) == 0
    assert main(["config", "include", "top.md"]) == 0
    assert main(["config", "show"]) == 0
    out = capsys.readouterr().out
    assert "left out: notes\n" in out
    assert "redact_terms: 3" in out
    assert "Falcon" not in out
    assert main(["config", "show", "--terms"]) == 0
    assert "Project Falcon\n    星火计划\n    Acme" in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    assert main(["config", "add-term"]) == 1
