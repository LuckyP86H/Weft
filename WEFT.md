# WEFT.md — Project Spec (v0.1)

> Weft (n.): a thread woven through fabric to bind it together.
> Weft is a privacy-first personal MCP server that turns chaotic daily inputs
> into clean, linked Obsidian notes — so fleeting thoughts become a knowledge
> graph instead of evaporating.

---

## 1. The mental model: agent vs. MCP server

This is the single most important section. Read it before writing any code.

- **The agent (Claude Code / Claude Desktop) does the thinking.** It understands
  your intent, decides which tool to call, summarizes, extracts entities,
  chooses tags, and writes prose.
- **The Weft MCP server does the doing.** It exposes deterministic tools:
  scrub text, write a file, search the vault, propose links. It makes no
  network calls, holds no API keys, and never "decides" anything fuzzy.
- **Rule of thumb:** if it requires judgment, it belongs in the agent. If it's
  a deterministic operation on local data, it belongs in the server.

```mermaid
sequenceDiagram
    actor You
    participant Claude as Claude (agent)
    participant Weft as Weft MCP server
    participant Vault as Obsidian vault
    You->>Claude: "capture this: <raw text>"
    Note over Claude: understands intent,<br/>picks source_type and title
    Claude->>Weft: tools/call weft_capture(text, source_type) over stdio
    Weft->>Weft: 1. hygiene scrub (deterministic)
    Weft->>Vault: 2. write markdown + frontmatter to the inbox folder
    Weft-->>Claude: 3. { note_path, redactions }
    Note over Vault: [[wikilinks]] become the knowledge graph<br/>(rendered by Obsidian)
```

## 2. Design principles

1. **Solid first, fancy later.** v0.1 is a few small tools and one read-only
   resource, well-tested. Nothing more.
2. **Deterministic over clever.** The server does exact, testable operations
   (regex, file I/O, token overlap). All fuzzy work lives in the agent.
3. **Local-only.** stdio transport. No network calls from the server, ever.
   The vault lives on disk.
4. **Obsidian-native.** Frontmatter + `[[wikilinks]]`. Weft does not build a
   graph database — Obsidian already renders the graph. Weft's job is to write
   notes worth graphing.
5. **Hygiene is enforced, not optional.** Every write path runs through the
   scrubber. There is no tool that writes raw unscrubbed text to the vault.

## 3. Privacy architecture (the core innovation)

Two layers. v0.1 ships layer 2; layer 1 is parked (see §8).

- **Layer 1 — scrub-at-capture (future):** a tiny local CLI (`weft scrub`)
  that cleans clipboard text *before* it reaches the LLM. This is the only
  layer that prevents raw text from leaving the machine, because in MCP the
  agent always sees your input before calling a tool.
- **Layer 2 — scrub-at-store (v0.1):** the server scrubs every write. This
  guarantees the vault stays clean no matter which client calls the server,
  and makes notes safe to sync, share, or publish later.

### What gets redacted (v0.1, deterministic)

| Category | Method | Marker |
|---|---|---|
| Credentials & secrets | Regex: known token formats (`sk-…`, GitHub, GitLab, Slack, AWS, Google, Stripe, Hugging Face, npm, Telegram, SendGrid, Linear, Supabase, Shopify, Twilio, age, Discord webhooks, JWT), private key blocks, bearer and Basic auth, `user:password@` in URLs, values named by a header, a command-line flag, a Wi-Fi QR code or a `.netrc` line; and `key: value` pairs whose key names a secret (`password`, `DB_PASSWORD`, `"clientSecret"`, `密码：`) and whose value looks like one, not a common placeholder (`required`, `${VAR}`) or simple code (`os.getenv(...)`, though a literal default inside it is redacted) | `[REDACTED:credential]` |
| Email addresses | Regex | `[REDACTED:email]` |
| Phone numbers | Structure: North American, Chinese, or a `+`/`00` prefix; other 10-12 digit numbers only after a word such as `phone` or `电话` | `[REDACTED:phone]` |
| ID and card numbers | Chinese resident ID, payment card and IBAN numbers with a valid check digit | `[REDACTED:id_number]` |
| Configured terms | User's `redact_terms` list, case-insensitive, with any spacing, `-` or `_` between its words: company name, project codenames, team names, internal URLs | `[REDACTED:term]` |

Markers are visible on purpose — you should *see* what was removed.

The redaction report carries **counts by category only** (`{term: 2}`), never the
matched text. Writing the matched text into frontmatter or logs would make the report
itself the leak.
Every scrub returns a report: `{ redactions: [{category, count}], scrubbed_text }`.
Deliberately out of scope for v0.1: ML-based PII/NER detection (fuzzy → belongs
in a later layer, or in the agent's judgment).

## 4. v0.1 tools (five, atomic) and one resource

### `weft_scrub`
- **In:** `{ text: string }`
- **Out:** `{ scrubbed_text, redactions: [{category, count}] }`
- **Behavior:** pure function, no file I/O. Runs the §3 patterns, then
  the user's `redact_terms`.
- **Why first:** the testable core. Table-driven unit tests live here.

### `weft_capture`
- **In:** `{ text: string, source_type: enum, source?: string, title_hint?: string,
  note_type?: string, summary?: string, domain?: string, hub?: string,
  tags?: string[], dry_run?: bool }`
- `source_type`: `article | news | video | thought | book | seminar | work | conversation | other`
- **Out:** `{ note_path, redactions }`
- **Behavior:**
  1. Run `weft_scrub` on `text`.
  2. Generate filename: `YYYY-MM-DD-HHmm-<slug>.md` (slug = up to 10 CJK
     characters kept as-is, then the first ~5 lowercase words,
     ASCII-folded and hyphenated).
  3. Write to the inbox folder with frontmatter (see §6). `inbox/` by default;
     `weft config set-inbox "<folder>"` points it at the vault's own inbox.
  4. Never overwrites: on collision, append `-2`, `-3`.
  5. `hub` must name an existing note, and one whose name the scrubber would
     change is refused. Text with a broken character (half an emoji) is refused.
- **Note:** the agent supplies `source_type` and `title_hint` from its
  understanding of your message — the server just files deterministically.

### `weft_search`
- **In:** `{ query: string, limit?: number }` (default limit 10)
- **Out:** `[{ path, snippet, score }]`
- **Behavior:** case-insensitive full-text search over `*.md` in the vault,
  ranked by simple term frequency; a word in the file name counts as 10
  mentions. Snippet = ~2 lines around first match, or the opening lines when
  only the name matched.
  Matching runs on the scrubbed note with the markers taken out. If it ran on
  the raw note, a hidden value could be guessed letter by letter from which
  queries hit.

### `weft_read_note`
- **In:** `{ note_path: string, offset?: number }`. `note_path` is a path (`.md`
  optional), a name, or a `[[link]]` as another note or `weft_suggest_links` writes it.
- **Out:** `{ note_path, text, next_offset, total_chars }`
- **Behavior:** the whole note is scrubbed, then cut into pages of up to 10,000
  characters, at a line break where possible. `next_offset` is null on the last
  page. A name that several notes share is refused with their paths; a hidden,
  withheld or missing note gets one and the same error.
- **Why:** a snippet says where something is, not what it says. Without this the
  agent answers from two lines, or reads the file through another tool that
  scrubs nothing.

### `weft_recent`
- **In:** `{ days?: number, limit?: number }` (defaults 7 and 20)
- **Out:** `[{ path, title, date, dated_by, source_type }]`, newest first
- **Behavior:** a note's date is the `created` field in its frontmatter, or the
  file's last change when it has none (`dated_by` says which). A `created`
  date can be newer than a preserved file time, so an old file is still read
  when it names a month of the period. Dates more than a day in the future are
  left out.
- **Why:** search needs a word to look for; "what did I capture this week?" has
  none. It is also what a weekly review starts from.

### `weft_suggest_links`
- **In:** `{ note_path: string }` (path, name or `[[link]]`) or `{ text: string }`
- **Out:** `[{ candidate: "[[Note Title]]", score, matched_terms: [...] }]`
- **Behavior:** scrub both sides, then tokenize (stopword-filtered, CJK as
  two-character terms), so `matched_terms` never carries a piece of a secret;
  score existing notes by overlap, each shared term weighted by how rare it is
  in the vault (BM25 IDF), so boilerplate every note shares counts for almost
  nothing. Notes the input already links to are skipped. Deterministic
  ranking; the *agent* decides which links to insert.
- **Why not auto-link:** linking is a judgment call → belongs in the agent.

### `weft_vault_info`
- **In:** nothing. **Out:** `{ root, is_obsidian_vault, note_count, notes_withheld, paths_excluded, conventions_file }`
- **Behavior:** reports which vault the server is bound to, and how many notes
  are withheld because their path looks like it holds something sensitive. Milestone 0's
  proof-of-wiring tool, and the first call to make when something looks wrong.

### Every tool
- **Unknown arguments are refused.** The SDK drops them by default, so a typo
  such as `dryrun: true` would have written a real note.
- **Errors name the argument, not its value,** and values stay out of the log.
  The one exception is a `note_path` that isn't found, which comes back scrubbed.
- **Reads go through `reading.py`:** visible notes inside the vault only, whole
  file, scrubbed. The scrubbed text stays in memory until the file changes, so
  only the first search after a start pays for scrubbing. Raw text is not kept.

### Command `weft audit` (not a tool)
- Lists existing text files the scrubber would change (notes, plugin
  `data.json`, canvas boards, a stray `.env`): file, category, lines, and
  how many files were checked; `--json` for scripts. It
  edits nothing, because Weft never edits existing notes. It is a terminal
  command because an agent has no use for a map of where secrets live.

### Command `weft doctor` (not a tool)
- Checks what a client would run into: the Python version, the vault, the inbox
  (without writing to it), withheld notes, and settings that only this terminal
  has. Then it prints the command and JSON to paste into Claude Code and Claude
  Desktop — carrying `WEFT_VAULT`/`WEFT_CONFIG` when only the terminal has
  them, or `--vault` when doctor was given one — and counts the captures
  (notes, days, in Chinese), which is what the
  definition of done in §9 asks for. Exit code 1 when something must be fixed.

### Resource `weft://conventions`
- **What:** the vault's own `AGENTS.md` (frontmatter fields, folders, hubs),
  scrubbed, offered only when the vault has one. The server instructions tell
  the agent it exists.
- **Why a resource:** it *shows* context the agent reads before capturing; it
  does nothing. Choosing a `domain` or `hub` from it is judgment → agent.

## 5. Vault layout and configuration

```
<vault>/
  inbox/              # fresh captures land here (weft_capture writes here)
  ...                 # the rest of the vault: Weft reads it, never changes it
```

`inbox/` is only the default. A vault that already has an inbox points Weft at
it with `weft config set-inbox "<folder>"` (below). Moving a capture out of the
inbox, into a folder and a template, is not Weft's job: you do it by hand, or
a plugin such as Nexus does it inside Obsidian (§12).

**The vault location is never hard-coded and never stored inside the vault**
(a config file in the vault can't tell you where the vault is). It is resolved
at startup, first hit wins:

1. `weft serve --vault <path>`
2. `WEFT_VAULT` environment variable
3. user config file (`~/.config/weft/config.json`, written by
   `weft config set-vault <path>`; `WEFT_CONFIG` overrides its location)

No hit → the server refuses to start and says how to fix it. It never guesses.
It also refuses when `WEFT_CONFIG` names a missing file, the file has an unknown
key, or the inbox is hidden, since each would silently ignore a setting.
`weft config detect` lists vaults from Obsidian's own registry, which is how
you re-point Weft after moving to a new machine.

`inbox_dir` lives in the same user config file (`weft config set-inbox`). It is
vault-relative, must stay inside the vault, and defaults to `inbox`.

Two lists say what the agent must not see. They are in the user config file
too, and `weft config show` counts the terms instead of printing them.

- `redact_terms` (`weft config add-term`): words of your own to redact. Storing
  them *inside* a vault you sync or publish would leak the very list the
  scrubber hides. A note with a term in its path is withheld. Weft refuses to
  start when the list is broken or the inbox's own name holds a term.
- `excluded` (`weft config exclude`): folders or notes, relative to the vault.
  `Vault` itself leaves them out, so no tool can list, read, link to or write
  into one, not even through a symlink. Case is ignored, because on macOS
  `security/` opens `Security/`. `weft audit` still looks there.

## 6. Note format

```markdown
---
title: "Why MCP servers should be deterministic"
created: 2026-10-11T02:30:00-04:00
source_type: article
source: "https://example.com/mcp-notes"
tags: []
scrubbed: true
redactions:
  - { category: "term", count: 2 }
---

<scrubbed body text>
```

- `type` (from `note_type`), `domain`, `hub` and `summary` are written only
  when the agent supplies them,
  in between `source` and `tags`. They exist so a captured note matches the
  vault's own conventions (an AGENTS.md, say) and the user's other tools accept
  it as is. `hub` must be an existing note and is written as `"[[Hub]]"`.
- `tags` starts empty unless the agent passes some; the agent may propose tags, you confirm.
- Body is the scrubbed text, verbatim otherwise — the server does not
  summarize or rewrite (judgment → agent).

## 7. Tech stack

Python 3.15, `mcp` (official Python SDK, v2.x — `MCPServer` + `@mcp.tool()`
decorator), `uv` for project/environment management, `pytest` for tests.
stdio transport.

Why Python and not the TypeScript stack from the todo guide: you already think
in Python, and Weft is about learning MCP — not a second language at the same
time. The MCP concepts are identical (tools, schemas, lifecycle); the Python
SDK generates input schemas from type hints, so there is no zod equivalent to
learn and the `@mcp.tool()` decorator reads like plain Python. This path was
verified end-to-end (2026-10-11): venv install, stdio `initialize →
tools/list → tools/call`, a valid call returns the scrubbed result, and
invalid input is rejected before the tool function runs.

Project layout:
```
weft/
  pyproject.toml          # uv project; `weft` console script
  src/weft/
    config.py             # WHERE is the vault (flag > env > user config)
    discovery.py          # read-only: vaults Obsidian already knows about
    vault.py              # safe filesystem boundary (path-escape guard, note listing)
    reading.py            # the one place note text is read: whole file in, scrubbed text out
    cache.py              # scrubbed notes kept in memory until the file changes; never on disk
    tools/                # thin MCP adapters, one module per tool or resource: register(mcp, vault)
    server.py             # composition root: build_server(vault) -> MCPServer
    cli.py                # `weft serve`, `weft audit`, `weft doctor`, `weft config ...`
    scrub.py              # (milestone 1) hygiene layer, pure functions; the one entry point
    scrub_labels.py       #   secrets found by their label: password: x, tables, headings
    scrub_numbers.py      #   phone, ID card and payment card numbers
    capture.py            # (milestone 2) frontmatter + filename generation + inbox write
    search.py             # (milestone 3) term-frequency search, pure functions
    recent.py             # notes by date, and how many of them Weft captured
    links.py              # (milestone 4) token-overlap link suggestions, pure functions
    doctor.py             # is the setup right, and what to paste into a client
    audit.py              # which existing notes hold something secret-looking, for the owner
  tests/                  # one file per layer; test_cli_stdio.py runs the real server
```

Dependency direction is one-way: `cli → server → tools → (vault, domain)`;
`config` and `discovery` are standalone. Only `server.py` and `tools/` import
`mcp`, so domain code stays plain, testable Python.

Run locally: `uv run weft serve` (stdio JSON-RPC), or without uv:
`/absolute/path/to/weft/.venv/bin/weft serve`.

## 8. Explicitly NOT v0.1 (parked, not forgotten)

- Layer-1 `weft scrub` CLI pre-filter (privacy §3)
- Auto-tagging / entity extraction via embeddings (needs a model; fuzzy → agent)
- `daily_digest` (that's an agent *prompt*, not a server tool — candidate for
  MCP Prompts in v0.2)
- MCP Resources for the notes themselves (v0.1 exposes only the vault's
  AGENTS.md, as `weft://conventions`)
- Cloud sync, or hosting Weft on a server. Cloudflare Python Workers could run
  it, but a Worker can't read a vault on your disk, so the notes would have to
  be uploaded first, and keeping them local is the point. Weft stays a local
  stdio server.
- A mobile capture endpoint. This is the one job a Worker might get, once the
  local tools are reliable and the need is real: scrub an incoming thought and
  queue it until the local side collects it. The vault itself never leaves the
  machine.
- An Obsidian plugin, for good: Nexus is the in-Obsidian companion (§12)
- Anything with a network call

## 9. Build order (milestones)

0. **Foundation (done):** config resolution, vault boundary, server wiring,
   CLI, `weft_vault_info` as the one proof-of-wiring tool, tests per layer
1. `weft_scrub` with pytest parametrized tests (the core — get this right) (done)
2. `weft_capture` (frontmatter + file writing + collision handling) (done)
3. `weft_search` (done)
4. `weft_suggest_links` (done)
5. `claude mcp add` → dogfood for one week on real daily inputs (after
   phase 3.5 below, on a vault with personal notes only)
6. Settings (`inbox_dir`, `redact_terms`, `excluded`) + README polish (done)

Planning talks in phases. This is how they map to the milestones:

| Phase | Milestones | Status |
|---|---|---|
| 1 | 0, the foundation | done |
| 2 | 1-2, `weft_scrub` and `weft_capture` | done |
| 3 | 3-4, `weft_search` and `weft_suggest_links`, plus `weft://conventions` | code done |
| 3.5 | scrubbing and read fixes, strict input, `weft audit`; plus `weft_read_note`, `weft_recent` and `weft doctor`, which the week needs; then the dogfood week (5) starts on a personal-only vault ([guide](docs/dogfood-week.md)) | code done, week next |
| 4 | excluded folders and `redact_terms` (6); work notes only after the dogfood week has tried both | code done |
| 5 | shaped by the dogfood week: a contract block in the vault's AGENTS.md, linked captures, possibly guarded edits | later |

**Definition of done for v0.1:** at least 10 captures on 4 or more days, 3 or
more of them in Chinese, all created by `weft_capture`; planted fake secrets and
terms never show up in files Weft wrote or in tool results; search answers at
least 2 real questions; and `suggest_links` surfaces at least one useful
connection you wouldn't have made.

## 10. How to build with Claude Code

v0.1 is built. To keep working on Weft with Claude Code (or any coding agent),
point it at [AGENTS.md](AGENTS.md), which has the commands and the rules, and at
the phase you're on in §9. The tutor protocol in §11 still applies to new
milestones.

## 11. Builder-as-tutor protocol

The AI building Weft is also the teacher. After each milestone (§9), it must
do three things before moving on — briefly, no lectures:

1. **Name the concept** just implemented, in ≤5 lines, tied to the code just
   written. (E.g. after milestone 1: "You just saw bad input rejected before
   your function ran — that's input validation from your type hints, the same
   protection zod gave you in the todo guide, now free.")
2. **Give one command to try yourself.** Something you can run in the next
   60 seconds that makes the concept tangible.
3. **Point at one thing to notice.** (E.g. "Watch the JSON-RPC `tools/call`
   request in the Inspector — that's the exact moment the agent hands control
   to your server.")

Every tool also gets a one-line **"why a tool"** note: why this is a Tool and
not a Resource or a Prompt. (Rule of thumb: tools *do* things, resources
*show* things, prompts *package* reusable instructions.)

**Concept checklist — all covered by end of v0.1:**

| Milestone | Concept you will understand |
|---|---|
| 1 — scrub | Tool definition via `@mcp.tool()`, input schemas auto-generated from type hints, invalid input rejected before your code runs, pure functions as tools |
| 2 — capture | stdio transport, the `initialize → tools/list → tools/call` lifecycle, server-side file I/O |
| 3 — search | Tool design (limits, ranking), returning structured results the agent can reason over |
| 4 — suggest_links | Where the server stops and the agent starts (ranking vs. deciding) |
| 5 — `claude mcp add` | Client configuration, scopes, Inspector debugging when a call fails |
| `weft://conventions` | Resources vs. tools: context the agent reads, not an action; server instructions as the hint that it exists |

## 12. Usage guide — from built to daily habit

### Your first 15 minutes (do this the day v0.1 is done)

1. **Inspector:** run `npx @modelcontextprotocol/inspector@0.17.2 /absolute/path/to/weft/.venv/bin/weft serve`
   (pinned to the version the GIF was recorded with; newer releases have a different layout),
   open the URL it prints, click **Connect**, then **Tools → List Tools →
   weft_scrub**. Run it with
   `My key is sk-abc123XYZ456def and my email is paul@example.com`.
   Watch the redaction report — that's your hygiene layer working.

   ![Calling weft_scrub in the MCP Inspector](docs/images/inspector-scrub.gif)
2. **Claude Code:** run `claude mcp add --transport stdio --scope user weft -- /absolute/path/to/weft/.venv/bin/weft serve`
   (put options like `-e` after the server name; the vault comes from `weft config set-vault`),
   then say: *"capture this thought: just realized deterministic tools beat
   clever prompts for filing"*. Open your inbox folder (`inbox/`, unless you
   ran `weft config set-inbox "<folder>"`) — your note is there, frontmatter
   and all.
3. **Obsidian:** open the vault, find the note, switch to Graph view.
   One node. Come back after a week of captures and watch it grow.

### Per-tool concrete examples

**`weft_scrub` — "is this safe to store?"**
Paste anything work-adjacent into the Inspector first. If the report shows
`[REDACTED:term]` hits, your `redact_terms` list is doing its job. Tune it
until real work notes come back clean.

**`weft_capture` — the daily driver.**
In Claude Code or Claude Desktop, just talk:
- *"capture this article: <paste> — source_type article"*
- *"quick thought: Bible study tonight was about stewardship"*
- *"I read a PR that used CRDTs for collaborative editing, work-related"*
  → the agent picks `source_type: work`, the server scrubs company terms
  the note lands in your inbox folder with `scrubbed: true`.

**`weft_search` — "what did I think about X?"**
*"search my vault for CRDT"* → you get paths + snippets. This is the moment
the project pays off: your past self answering your present self.

**`weft_suggest_links` — "what connects?"**
After ~10 notes: *"what should my note on CRDTs link to?"* → ranked
`[[candidates]]` with matched terms. You (or the agent, at your direction)
insert the links. Open Graph view and see threads appear.

<img src="docs/images/inspector-suggest-links.png" width="400" alt="weft_suggest_links in the MCP Inspector: ranked candidates with the shared terms behind each score">

*The same call in the Inspector, on a four-note demo vault. On a vault this
small, everyday words such as `make` and `step` still count; the rarity
weighting matters more as the vault grows.*

### With an AGENTS.md vault and Nexus

Each part does what it is good at, and none of them repeats another's job:

| Part | Owns | Does not |
|---|---|---|
| **Claude** (the agent) | Judgment: which `note_type`, `domain`, `hub`, `summary`, `tags`; which suggested links are real | Touch the disk directly |
| **Weft** (this server) | Scrubbing, filing into the inbox folder, search, link ranking, handing over `AGENTS.md` | Call a model, or decide anything fuzzy |
| **Nexus** (in Obsidian) | Templates, Bases tables, hubs, hygiene, moving notes into their domain | Need to rewrite Weft's notes: they already carry the fields its hygiene check looks for |

Setup, once: `weft config set-inbox "Inbox & Thoughts"`. Then in Claude Code,
say *"capture this thought: …"*. Claude reads `weft://conventions`, fills the
vault fields and calls `weft_capture`. In Obsidian, Nexus's hygiene check
finds nothing to fix, and the note digest its classification audit sends
already has the note's `type`, `domain` and `summary`.

### A day in the life (the end goal, in miniature)

- **Morning:** article → `weft_capture` → filed in 5 seconds, no filing system to maintain.
- **Work:** PR insight → captured with `source_type: work` → company terms auto-redacted → safe in your personal vault.
- **Evening:** fleeting thought → captured → `weft_suggest_links` connects it to last week's book note → new idea you wouldn't have had.
- **Weekend:** `weft_search` across the week → review in Obsidian graph → inspiration compounds.

That's the whole loop: capture without friction, hygiene without thinking,
connections without manual gardening.
