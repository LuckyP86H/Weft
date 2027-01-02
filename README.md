# Weft

Weft is a privacy-first MCP server for your local Obsidian vault. You tell Claude what to capture or look up. Claude does the thinking, and Weft does the deterministic part: it redacts many common secrets, emails, phone numbers and ID or card numbers from the notes it writes and the text it returns (best effort: see [Privacy limits](#privacy-limits)), files new notes in your inbox folder, searches and reads the vault, and ranks existing notes as link candidates. Weft makes no network calls, holds no API keys, and never edits or deletes an existing note.

The full spec and roadmap live in [WEFT.md](WEFT.md). What it offers today (milestones 0-4 of WEFT.md):

- `weft_vault_info`: which vault the server is bound to
- `weft_scrub`: redact secrets, emails and phone numbers, with a counts-only report
- `weft_capture`: scrub text and file it as a new note in your inbox folder (never overwrites; `dry_run` previews)
- `weft_search`: search of note text and file names, ranked by term frequency, with scrubbed snippets
- `weft_read_note`: one whole note, scrubbed, by path, name or `[[link]]`; a long note comes in pages
- `weft_recent`: the newest notes, by the date in their frontmatter, for "what did I capture this week?"
- `weft_suggest_links`: rank existing notes as `[[wikilink]]` candidates by the rare words they share; the agent decides what to link
- `weft://conventions` (a resource): your vault's `AGENTS.md`, when it has one

You can also hide things of your own: words to redact (`redact_terms`: company names, codenames, people) and folders or notes the agent never sees. See [Hide your own words and folders](#hide-your-own-words-and-folders).

What Weft won't do:

- Edit, move, rename or delete a note that already exists. `weft_capture` only creates new files, and never overwrites one.
- Call a model or any other network service. It holds no API keys.
- Read `.obsidian/`, `.trash/`, `.git/` or other hidden folders.
- Make judgment calls, such as which tags or links a note gets. That's the agent's job.

## Privacy limits

Scrubbing is pattern matching and it is best effort. `scrubbed: true` in a note means the rules ran, not that the note is clean. Known gaps today:

- Without a label, only formats Weft knows are recognised: logins in URLs, JWT, private keys, and tokens from OpenAI-style `sk-`, GitHub, GitLab, Slack, AWS, Google, Stripe, Hugging Face, npm, Telegram, SendGrid, Linear, Supabase, Shopify, Twilio and age, plus Discord webhook URLs. A header (`Authorization: Token ...`, a session cookie), a command-line flag (`--password ...`, `curl -u user:pw`, `sshpass -p ...`), a Wi-Fi QR code and a `.netrc` line also name their secret. A bare password, a signed URL or another provider's token goes through.
- A URL password with a raw `/` can leave a part behind (`user:p@ss/word@host`), or be missed when it starts with a few digits and a `/`.
- `key: value` secrets are judged by shape, so some are kept: tokens with no digit that read like a word (`secret: apple`, or a token value in Chinese with no digit), passwords under 4 characters after keys like `DB_PASSWORD`, plain-word passwords in a table, a list or a sentence (`my password is sunflower`; `sunflower7` is caught) or after a flag and a space (`--password sunflower`; `--password=sunflower` is caught), a password under a label with no colon or heading mark, a plain-word `passcode:` or `PIN:` (digits under either are redacted, as are one-time and recovery codes under their labels), HTML tables and CSV, YAML `name:`/`value:` pairs on two lines, the second line of a YAML block scalar, and the tail of an unquoted multi-word passphrase after its first word (quote it to redact it whole).
- Phone numbers are recognised by structure. A 10-digit number after a word such as `order`, `booking`, `Meeting ID` or `订单` is kept, and so is `123 456 7890` with no word such as `phone` in front. Chinese ID, payment card and IBAN numbers are redacted when their check digit is right; other ID, passport and account numbers are kept.
- Search, link suggestions and `weft_read_note` give the agent, and so its model provider, scrubbed text only. That is only as good as the rules: a secret no rule recognises is still shown, and `weft_read_note` shows the whole note, not two lines of it.
- Notes in an encoding other than UTF-8 may hide a label such as `密码` from the rules.
- Some notes are left out. A note whose path looks like it holds a secret, an email address or a phone number is withheld, and `weft_vault_info` counts it. Hidden folders, symlinks, files over 2 MiB and files that can't be read as text are skipped.
- Some ordinary text is redacted by mistake (numbers shaped like a phone number, such as `call 1700000000`, some code or prose after words like `token:`, and most Chinese text of four or more characters after `密码：`, because it could be the password; clear notes such as `密码：请联系管理员` are kept). Run `weft_scrub` first on a text that matters: it shows the result and writes nothing.
- Handles such as `@name@mastodon.social` and addresses ending in `.local`, `.lan` or `.internal` are not treated as email.
- When something is redacted, the rest of the text stays as it was, except that Windows line endings become plain ones, zero-width characters are dropped and full-width letters become ASCII ones.
- `redact_terms` are matched as you wrote them, give or take case, spaces, `-` and `_`. A nickname, an abbreviation, a translation or a term split by formatting (`**Acme** Corp`) is a different word: add it too.
- An excluded note is never read, but other notes may still mention it. `[[Divorce papers]]` in a note you do share shows that name.
- The agent sees your text before Weft does. And an agent that can read files on your computer, as Claude Code can, doesn't need Weft to read the vault or Weft's own config file.

Use Weft on personal notes only for now. `redact_terms` and excluded folders are there, but work notes wait until the [dogfood week](docs/dogfood-week.md) shows that they hold up.

## Setup

Requires Python 3.15 and [uv](https://docs.astral.sh/uv/) 0.13.4+ (`brew upgrade uv`). `uv sync` fetches everything else. (0.13.4 is the floor because of the October 2026 eMudhra/emSign CA incident: earlier uv releases bundle CA certificates that still trust the compromised emSign intermediate CAs.)

```sh
uv sync
uv run weft config detect                  # vaults Obsidian knows about on this machine
uv run weft config set-vault "/path/to/vault"
uv run weft config set-inbox "Inbox & Thoughts"   # optional: where captures go (default: inbox)
uv run weft config show
uv run weft doctor                         # checks all of it, prints what to paste into Claude
```

`weft doctor` says what is wrong and what to do about it, or prints the exact command and JSON that connect Claude Code and Claude Desktop — including `WEFT_VAULT`/`WEFT_CONFIG` when only your terminal has them, so the pasted setup serves the same vault with the same privacy settings. `weft doctor --vault <path>` checks that vault instead. It also counts your captures. It changes nothing.

### Where is my vault?

Weft has no built-in vault path. At startup it takes the first of:

1. `weft serve --vault <path>`
2. `WEFT_VAULT=<path>`
3. the saved setting from `weft config set-vault` (`~/.config/weft/config.json`)

If none is set it refuses to start and tells you how to fix it. On a new laptop, just run `weft config detect` and `set-vault` again.

Weft also refuses to start when `WEFT_CONFIG` names a file that isn't there, when the config file has a key it doesn't know or a setting of the wrong type, when the inbox is excluded or has one of your `redact_terms` in its name, when `WEFT_CONFIG` or `WEFT_VAULT` is set but empty, or when the inbox is a hidden folder. Each of these would otherwise be ignored without a word.

### Hide your own words and folders

```sh
uv run weft config add-term "Acme Corp" "Project Falcon"   # redacted wherever they appear
uv run weft config add-term                                # or type them, so they stay out of your shell history
uv run weft config exclude Security "Journal/Private.md"   # never listed, searched, read or linked
uv run weft config show --terms                            # all settings; without --terms the words are only counted
```

`remove-term` and `include` undo them. Restart the Claude app afterwards: the server reads its settings when it starts.

- "Project Falcon" also covers `project-falcon`, `PROJECT_FALCON`, `ProjectFalcon`, `Project.Falcon`, `Project+Falcon` and the two words on two lines. "Acme" also covers `acme_prod` and `AcmeCorp`. A term of up to three ASCII letters or digits has to stand alone (a plural still counts), so "AI" doesn't turn "said" into a marker, but "AIs" goes.
- A note with a term in its path is withheld from every result — including split by folders, as in `Project/Falcon.md` — like one with an email address in its name. `weft doctor` says how many there are. Excluding `Journal/Private` also hides `Journal/Private.md`, and `weft config exclude` warns at once when a path matches nothing in the vault, so a typo doesn't look like success.
- Both lists live in `~/.config/weft/config.json`, never in the vault: if you sync or publish the vault, the list would give away the very words it hides.
- Excluding `Journal` hides the folder and also a note called `Journal.md` next to it.
- `weft audit` still checks excluded folders, because they sync too. It doesn't report your terms.

### Check what your vault already holds

```sh
uv run weft audit
```

It lists text files that already hold something the scrubber recognises — notes, and also a plugin's `data.json`, a canvas board or a stray `.env`, which sync just the same: the file, the category and the line numbers, never the text itself. It changes nothing and is not offered to the agent. A path that looks secret is redacted in the list; add `--show-paths` to see it. Hidden folders such as `.trash` are checked too, because deleted notes still sync. Files it could not read, broken links and links that leave the vault are listed as not checked, and the summary says how many text files were checked. Add `--json` for the same report in a form a script can read. The exit code is 0 when nothing matched and 2 when there is something to look at. An empty list means no rule matched, not that the vault is clean.

Scrubbing is the slow part of a search: about 5 ms a note. So Weft keeps the scrubbed text of each note in memory until the file changes. It is never written to disk and is gone when the server stops. With 1,000 notes, the first search for a common word takes about 5 seconds and the next ones about 0.1; link suggestions go from about 5 seconds to 0.3. `uv run python scripts/benchmark.py 1000` measures it on your machine.

### Try it in the MCP Inspector

The [MCP Inspector](https://github.com/modelcontextprotocol/inspector) is a web UI that talks to the server the way Claude would, so you can call each tool by hand before wiring up a client:

```sh
npx @modelcontextprotocol/inspector@0.17.2 /path/to/Weft/.venv/bin/weft serve
```

The version is pinned because the screenshots below were taken with 0.17.2; newer Inspector releases have a different layout, though Weft behaves the same. Open the URL it prints, click **Connect**, then **Tools → List Tools**, pick a tool and **Run Tool**:

![Calling weft_scrub in the MCP Inspector: the key, email and phone number come back as REDACTED markers with a counts-only report](docs/images/inspector-scrub.gif)

### Use it from Claude Code

```sh
claude mcp add --transport stdio --scope user weft -- /path/to/Weft/.venv/bin/weft serve
```

Use the venv binary, not `uv run`: Claude Desktop may not have `uv` on its PATH, and the binary needs no install step at launch. Put the server name **before** options such as `-e` (`-e` takes several values and would swallow the name); anything after `--` is the command that runs. The vault comes from `weft config set-vault`, so you don't need `-e`. To pin a vault in the client config instead, use `claude mcp add --transport stdio --scope user weft -e WEFT_VAULT=/path/to/vault -- /path/to/Weft/.venv/bin/weft serve`.

### Use it from Claude Desktop

Add Weft to `claude_desktop_config.json` (on macOS, `~/Library/Application Support/Claude/claude_desktop_config.json`) and restart Claude Desktop:

```json
{
  "mcpServers": {
    "weft": {
      "command": "/path/to/Weft/.venv/bin/weft",
      "args": ["serve"]
    }
  }
}
```

### Use it with a vault that has an AGENTS.md

If your vault keeps its rules for AI agents in an `AGENTS.md` at its root (frontmatter fields, folders, hubs), Weft hands that file to Claude as the `weft://conventions` resource and tells it to follow the file when capturing. Claude picks the values that need judgment; Weft scrubs and files the note. The result looks like a note your other tools made. When Claude fills `domain`, `hub` and `summary`, the note already has the fields that Nexus's hygiene check looks for, so Nexus has nothing to fix.

```mermaid
flowchart LR
    you([You]) -->|"capture this thought ..."| claude["Claude<br/>(judgment)"]
    claude -->|"reads weft://conventions<br/>(your AGENTS.md)"| weft
    claude -->|"weft_capture(text, note_type, domain,<br/>hub, summary, tags)"| weft["Weft MCP server<br/>(scrub + file, no network)"]
    weft -->|"new note in your inbox folder"| vault[("Obsidian vault")]
    nexus["Nexus<br/>(templates, Bases, hubs)"] -->|"nothing to fix when domain,<br/>hub and summary are set"| vault
```

Here is that capture call made by hand in the Inspector, with the fields Claude would fill from your AGENTS.md:

<img src="docs/images/inspector-capture.png" width="400" alt="weft_capture in the MCP Inspector: domain, hub and tags filled in, the note filed under Inbox & Thoughts with one email redacted">

The note then comes out like this (the email was scrubbed before anything touched the disk):

```markdown
---
title: "今天学了MCP：server 只做确定性的事，判断交给 agent。Ping me at [REDACTED:email]"
created: 2026-10-19T05:38:42+00:00
source_type: thought
type: "reflection"
domain: "Thought Stream"
hub: "[[Thought Stream]]"
summary: "MCP server 只做确定性操作，判断留给 agent。"
tags:
  - "inbox/thoughts"
scrubbed: true
redactions:
  - { category: "email", count: 1 }
---
```

`hub` must be an existing note, and a call with an unknown hub fails before anything is written. Vaults without an `AGENTS.md` get none of this and work as before.

### How Weft fits with Nexus

Nexus is an Obsidian plugin for capture, templates, hubs and Bases. Each part has one job:

| Part | Owns |
|---|---|
| **Claude** | Judgment: which note type, domain, hub, summary and tags; which suggested links are real |
| **Weft** | The agent's door into the vault: scrubbing, new notes in the inbox, search, link ranking |
| **Nexus** | Everything that changes an existing note, inside Obsidian: promoting inbox notes, templates, moving, backlinks |

There is one inbox. Nexus's quick thoughts and Weft's captures both land in it, and both leave it through Nexus or by hand. More detail is in [WEFT.md §12](WEFT.md#with-an-agentsmd-vault-and-nexus).

## Roadmap

- **Now (0.1.0, not yet released):** milestones 0-4 and `weft://conventions`, as listed above, plus the Phase 3.5 privacy work: more secret formats, one scrubbed read path, strict input and `weft audit`. Since then: your own `redact_terms` and excluded folders (Phase 4), `weft_read_note`, `weft_recent`, search by file name, `weft doctor`, and scrubbed notes kept in memory so that repeated searches are fast.
- **Next: the dogfood week** on a personal-only vault, following [docs/dogfood-week.md](docs/dogfood-week.md). Work notes only after that.
- **Phase 5, shaped by that week:** a machine-readable contract in the vault's `AGENTS.md`, captures that arrive with links, and possibly append-only edits with previews.
- **Later:** an evaluation of agent behavior, and a review prompt.

[WEFT.md §9](WEFT.md#9-build-order-milestones) maps phases to milestones.

## Develop

```sh
uv run pytest
uv run pylint $(git ls-files '*.py')
```

CI runs both. [AGENTS.md](AGENTS.md) has the rules for coding agents working on this repo.

Layers, one-way dependencies (`cli → server → tools → (vault, domain)`): `config`/`discovery` answer *where*, `vault` is the safe filesystem boundary, `reading` is the one place note text is read (and scrubbed), `cache` keeps that scrubbed text in memory, `scrub`/`capture`/`search`/`recent`/`links`/`audit`/`doctor` are the rest of the domain code (plain Python), `tools/` are thin MCP adapters (the tools plus the conventions resource), `server.py` is the composition root. Only `server.py` and `tools/` import `mcp`.
