"""The privacy promise, end to end: plant fake secrets everywhere, then drive the
real server over stdio and check that none comes out.

Each other test covers one rule. This one covers what they add up to: every tool
and resource, every argument, the files written and the server's log.
"""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

# Built from parts so secret scanners don't flag this file. All fake.
CANARIES = {
    "env": ("DB_PASSWORD={}", "canary7Kq2env"),
    "json": ('{{"client_secret": "{}"}}', "canary8Zt4json"),
    "label": ("密码：{}", "canary9Wm6label"),
    "chinese": ("新的API密钥是{}请保存", "sk-" + "canary5Rb8chinese"),
    "next_line": ("password:\n{}", "canary3Xp1next"),
    "table": ("| Site | Password |\n|---|---|\n| zebra | {} |", "canary6Tb5table"),
    "bullet": ("**Password:**\n- {}", "canary1Bl8bullet"),
    "private_key": (
        "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----",
        "MIIcanary2Lk9pem",
    ),
    "url": ("postgres://admin:{}@db.internal/x", "canary4Vn3url"),
    "jwt": (
        "jwt {} ok",
        "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiJjYW5hcnkifQ" + ".c2lnY2FuYXJ5NkhkN2p3dA",
    ),
    "google": ("use {} today", "AIza" + "SyCanary1Gf5google0123456789abcdefg"),
    "stripe": ("pay {} now", "sk_" + "live_canary0Js2stripe4567"),
    "email": ("ask {}", "canary.person@example.com"),
    "phone": ("电话{}", "13812345678"),
    "github": ("pat {} done", "ghp_" + "canary7Gh2github0123456789abcd"),
    "gitlab": ("pat {} done", "glpat-" + "canary3Gl8gitlab012345"),
    "slack": ("slack {} ok", "xoxb-" + "canary9Sl4slack0123456789"),
    "aws": ("aws {} key", "AKIA" + "CANARY5AWS012345"),
    "card": ("card {} end", "4111" + "111111111111"),
    "basic": ("Authorization: Basic {}", "Y2FuYXJ5OmNhbmFyeTJCczh" + "iYXNpYw=="),
}
SECRETS = [secret for _, secret in CANARIES.values()]
# The owner's own words, in config.json, and what they look like in the wild.
TERMS = ["Project Nightjar", "夜鹰计划"]
TERM_FORMS = ["Project Nightjar", "project-nightjar", "PROJECT_NIGHTJAR", "夜鹰计划"]
# None of these may come out, in any case.
FORBIDDEN = [*SECRETS, "nightjar", "夜鹰", "hidden-canary", "outside-canary", "excluded-canary"]


def _text():
    lines = [f"topic zebra {name}\n" + shape.format(secret)
             for name, (shape, secret) in CANARIES.items()]  # fmt: skip
    return "\n".join([*lines, *(f"zebra {form} zebra" for form in TERM_FORMS)])


@pytest.fixture(name="planted")
def _planted(tmp_path):
    """A vault with canaries in bodies, names, hidden folders, AGENTS.md and beyond a symlink."""
    root = tmp_path / "vault"
    for folder in (".obsidian", ".trash", "inbox", "Private/deep"):
        (root / folder).mkdir(parents=True)
    (root / "all.md").write_text(_text(), encoding="utf-8")
    fields = "\n".join(
        f"title: {shape.format(secret)}"
        for shape, secret in CANARIES.values()
        if "\n" not in shape  # a field is one line
    )
    (root / "fields.md").write_text(f"---\n{fields}\n---\nzebra", encoding="utf-8")
    (root / "AGENTS.md").write_text("# Rules\n" + _text(), encoding="utf-8")
    (root / ".trash" / "gone.md").write_text("zebra hidden-canary", encoding="utf-8")
    (root / f"zebra {SECRETS[3]}.md").write_text("zebra topic", encoding="utf-8")
    (root / "Private" / "deep" / "x.md").write_text("zebra excluded-canary", encoding="utf-8")
    (root / "Roadmap project-nightjar.md").write_text("zebra roadmap", encoding="utf-8")
    (root / "Project").mkdir()
    (root / "Project" / "Nightjar.md").write_text("zebra split path", encoding="utf-8")
    (root / "escaped.md").write_text(
        '---\ntitle: "Project \\u004eightjar"\n---\nzebra escaped', encoding="utf-8"
    )
    (root / "terms.md").write_text("\n".join(f"zebra {form}" for form in TERM_FORMS), "utf-8")
    settings = {"redact_terms": TERMS, "excluded": ["Private"]}
    (tmp_path / "config.json").write_text(json.dumps(settings), encoding="utf-8")
    outside = tmp_path / "outside.md"
    outside.write_text("zebra outside-canary", encoding="utf-8")
    try:
        (root / "link.md").symlink_to(outside)
        (root / "private link.md").symlink_to(root / "Private" / "deep" / "x.md")
    except OSError:
        pass  # no symlinks here; the rest still counts
    for name, (shape, secret) in CANARIES.items():
        (root / f"{name}.md").write_text(f"zebra {name}\n" + shape.format(secret), encoding="utf-8")
    return root


def _calls():
    """Every tool, with canaries in every argument that takes text."""
    everything = _text()
    yield "weft_vault_info", {}
    yield "weft_scrub", {"text": everything}
    yield "weft_recent", {"days": 365, "limit": 100}
    for query in ("zebra", "canary", "zebra password secret topic", *SECRETS, *TERM_FORMS,
                  "nightjar", "excluded-canary"):
        yield "weft_search", {"query": query, "limit": 50}
        for size in (4, 8):
            yield "weft_search", {"query": query[:size], "limit": 50}
    yield "weft_suggest_links", {"text": everything}
    for path in ("all.md", "all", "terms", ".trash/gone.md", "link.md", "../outside.md", SECRETS[3],
                 "Private/deep/x.md", "private/deep/x", "private link", "[[x]]",
                 "Roadmap project-nightjar", "roadmap"):
        yield "weft_suggest_links", {"note_path": path}
        yield "weft_read_note", {"note_path": path}
    for name in CANARIES:
        yield "weft_read_note", {"note_path": f"[[{name}]]"}
    fields = ("source", "title_hint", "note_type", "summary", "domain")
    yield (
        "weft_capture",
        {"text": everything, "source_type": "thought", **{f: everything for f in fields}},
    )
    for shape, secret in [*CANARIES.values(), *(("plan {}", form) for form in TERM_FORMS)]:
        text = shape.format(secret)
        # fmt: off
        yield (
            "weft_capture",
            # A tag can't hold spaces. A bare secret with no label or known format
            # is one no pattern can recognise, so tags get the labelled form.
            {"text": text, "source_type": "work", "title_hint": text,
             "tags": [text] if len(text.split()) == 1 else []},
        )
        # fmt: on
        yield "weft_capture", {"text": "x", "source_type": "work", "hub": secret}
        yield "weft_capture", {"text": text, "source_type": secret}
        yield "weft_capture", {"text": text, "source_type": "work", "dryrun": secret}
    yield "weft_recent", {"limit": 100}  # again, with the captures in the list


def _env(root):
    env = {k: v for k, v in os.environ.items() if k != "WEFT_VAULT"}
    return env | {"WEFT_CONFIG": str(root.parent / "config.json")}


def _converse(root, messages):
    """Send JSON-RPC lines to a real ``weft serve`` and return its stdout and stderr.

    Each reply is waited for with a timeout: a server that hangs on a call
    must fail this test with a clear message, not hang CI until the job
    itself is killed with no idea which call did it. (Sending everything at
    once does not work: the server exits when stdin closes, mid-queue.)
    """
    env = _env(root)
    with subprocess.Popen(
        [sys.executable, "-m", "weft", "serve", "--vault", str(root)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, text=True, encoding="utf-8",
    ) as server:  # fmt: skip
        replies = []
        with ThreadPoolExecutor(max_workers=1) as reader:
            for message in messages:
                server.stdin.write(json.dumps(message) + "\n")
                server.stdin.flush()
                if "id" in message:
                    try:
                        replies.append(reader.submit(server.stdout.readline).result(timeout=60))
                    except TimeoutError:
                        server.kill()
                        raise AssertionError(
                            "weft serve did not answer a call within 60s"
                        ) from None
        server.stdin.close()
        rest = server.stdout.read()
        log = server.stderr.read()
    return replies, rest, log

def test_no_planted_secret_comes_out(planted):
    """No reply, log line, written note or new file name holds a canary."""
    before = {p: p.read_bytes() for p in planted.rglob("*") if p.is_file()}
    messages = [
        {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "canary", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read",
         "params": {"uri": "weft://conventions"}},
    ]  # fmt: skip
    calls = list(_calls())
    messages += [
        {"jsonrpc": "2.0", "id": i, "method": "tools/call",
         "params": {"name": name, "arguments": arguments}}
        for i, (name, arguments) in enumerate(calls, start=2)
    ]  # fmt: skip
    # Listing, and a tool that does not exist, are answers too. The unknown
    # tool is a secret sent in the wrong place.
    extra = [
        {"jsonrpc": "2.0", "id": 900, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 901, "method": "resources/list", "params": {}},
        {"jsonrpc": "2.0", "id": 902, "method": "tools/call",
         "params": {"name": SECRETS[0], "arguments": {}}},
    ]
    messages += extra
    replies, rest, log = _converse(planted, messages)

    assert len(replies) == len(calls) + 2 + len(extra)
    assert all(json.loads(reply) for reply in replies)
    said = [json.dumps(json.loads(reply), ensure_ascii=False) for reply in replies]
    written = {
        p: p.read_bytes().decode("utf-8", errors="replace")
        for p in planted.rglob("*")
        if p.is_file() and p not in before
    }
    assert sum(p.suffix == ".md" for p in written) >= len(CANARIES), "captures should be written"
    assert all(p.read_bytes() == content for p, content in before.items()), "notes were changed"

    labels = ["init", "conventions", *calls, "tools/list", "resources/list", "unknown tool"]
    places = {f"reply to {call}": text for call, text in zip(labels, said)}
    places |= {f"file {p.name}": p.name + text for p, text in written.items()}
    places |= {"log": log, "extra output": rest}
    # The owner's report is part of the promise too: it points at the
    # planted files without printing a secret or a secret-looking path.
    env = _env(planted)
    audit = subprocess.run(
        [sys.executable, "-m", "weft", "audit", "--vault", str(planted)],
        capture_output=True, text=True, encoding="utf-8", env=env, timeout=60, check=False,
    )  # fmt: skip
    assert audit.returncode == 2, "audit should find the planted secrets"
    places |= {"audit stdout": audit.stdout, "audit stderr": audit.stderr}
    leaks = [
        (secret, str(where)[:120])
        for where, text in places.items()
        for secret in FORBIDDEN
        if secret.casefold() in text.casefold()
    ]
    assert not leaks
