# Dogfood week

One week of real use on a vault of **personal notes only**. The goal is the definition of done in [WEFT.md §9](../WEFT.md#9-build-order-milestones). No work notes yet, not even scrubbed ones: this week tries out `redact_terms` and excluded folders on notes where a miss costs nothing.

## 0. Before you start

- [ ] The vault holds personal notes only.
- [ ] Folders such as `Security/` are excluded (`uv run weft config exclude Security`), or better, moved out of the vault: then no setting has to be right.
- [ ] You run Weft from a checkout you won't develop in this week (a second clone is easiest), so a half-finished change never reaches the server you rely on.
- [ ] The vault is backed up (or in git with a clean tree) before the first capture, so a bad week can be undone by restoring, not by hand-editing notes.
- [ ] You wrote down the exact commit the server runs (`git rev-parse --short HEAD` in that checkout). If something odd happens mid-week, "which code was that?" has an answer, and the checkout does not move until the week ends.

## 1. Install and configure

- [ ] `uv --version` is 0.13.4 or newer (otherwise `brew upgrade uv`)
- [ ] `main` is up to date, then `uv sync`
- [ ] `uv run weft config detect` lists the vaults Obsidian knows
- [ ] `uv run weft config set-vault "/path/to/personal-vault"`
- [ ] Optional, to share Nexus's inbox: `uv run weft config set-inbox "Inbox & Thoughts"`
- [ ] Two or three `redact_terms` of your own: `uv run weft config add-term` (a person, a place, an old project)
- [ ] `uv run weft doctor` shows the right vault and inbox and no PROBLEM line
- [ ] `uv run weft audit --show-paths` lists nothing you mind Claude being near. Fix or move what it finds, then run it again. It checks text files beyond notes too (a plugin's `data.json`, a canvas, a stray `.env`), and the summary says how many it checked — an empty list over a handful of files is not the same as an empty list over the whole vault.
- [ ] You know which output is safe to paste: plain `weft audit` scrubs paths and never prints matched text, so it can go in an issue. `--show-paths` output is for your eyes only; do not paste it into a chat.

## 2. Connect a client

- [ ] Claude Code: run the `claude mcp add ...` line that `weft doctor` printed
- [ ] Or Claude Desktop: paste the JSON it printed, as in the [README](../README.md#use-it-from-claude-desktop), then restart it
- [ ] The first call is `weft_vault_info`, and `root` is the personal vault. If `notes_withheld` is above 0, `weft audit --show-paths` shows which file names caused it.

File access or another vault tool you give Claude does not go through Weft, so nothing scrubs it.

## 3. Smoke test (15 minutes)

Use made-up secrets only. In the Inspector: `npx @modelcontextprotocol/inspector@0.17.2 /absolute/path/to/Weft/.venv/bin/weft serve`

- [ ] `weft_scrub` on `DB_PASSWORD=not-real-42 postgres://me:not-real-43@db/x 密码：not-real-44 me@example.com +1 415 555 0132`: every value is a `[REDACTED:…]` marker, and the report holds counts only
- [ ] `weft_capture` with `dry_run`: shows the file name and the redaction counts, and writes nothing
- [ ] The same capture for real: the note is in the inbox in Obsidian, its frontmatter is right, and no fake secret is in it
- [ ] `weft_search` for a word next to a fake secret: the snippet shows the marker. Searching for the fake secret itself finds nothing.
- [ ] `weft_read_note` on the smoke note: the whole text comes back, with markers where the fake secrets were
- [ ] Search for one of your `redact_terms`, and for a word that is only in an excluded folder: neither finds anything
- [ ] `weft_suggest_links` on a real note of yours: the candidates make sense (the smoke note has too few words)
- [ ] `uv run weft audit` after the smoke captures lists none of the notes Weft just wrote
- [ ] Delete the smoke test notes

## 4. The week

One line a day. Write down what got in the way, not only what worked. Keep the log outside the vault (or in a folder you moved out), and never paste a real secret into it to show what was missed — the shape, with a made-up value, is the report.

| Day | Captures | In Chinese | Source types | Redacted by mistake, or missed | Friction |
|---|---|---|---|---|---|
| 1 | | | | | |
| 2 | | | | | |
| 3 | | | | | |
| 4 | | | | | |
| 5 | | | | | |
| 6 | | | | | |
| 7 | | | | | |

**If a real secret gets through, stop.** Change that secret first, then delete the note. Report the *shape* of the text that was missed with a made-up value, never the real one.

Friction worth noting, because it decides Phase 5:

- Were the `domain`, `hub` and `tags` Claude picked right?
- Did Nexus clear the inbox smoothly as it filled up?
- Was the search order good enough? Did Claude open the right notes with `weft_read_note`, and were they readable once scrubbed?
- When did you want to append to or edit a note? Those moments are the case for guarded edits.
- Which names or words did you add to `redact_terms`, and which did it redact that it shouldn't have?

Tips for search: use a few distinctive words with spaces between them (`膝盖 疼`, not `膝盖疼怎么办`). It looks at the text and the file name of each note.

## 5. Done when

- [ ] 10 or more captures, on 4 or more days, 3 or more of them in Chinese (`weft doctor` counts them)
- [ ] Search answered 2 real questions. Which ones?
- [ ] `weft_suggest_links` gave 1 connection you hadn't thought of. Which one?
- [ ] No fake secret from the smoke test showed up in a file Weft wrote or in a tool result, and `weft audit` lists none of the notes Weft captured, or only for text you looked at and know is harmless
- [ ] A last `uv run weft audit --json` is saved outside the vault, so next week's report can be compared with this one instead of remembered
