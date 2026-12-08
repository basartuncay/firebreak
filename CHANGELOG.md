# Changelog

## 0.2.4 (2026-12-08)

Security release. Two more ways around the checks are fixed, both follow-ups to 0.2.3 found by our own
testing: a percent-encoded repository name in an argument (`evilcorp%2Fpayload`), and the #23 allowlist
bypass when Firebreak's taint memory has overflowed. Upgrade from 0.2.3 needs no steps. In overflow only,
a display name or a list of addresses under a key that is not a destination is now held for approval.

### Security

- A percent-encoded name in an argument is traced like the plain one: `repo: "evilcorp%2Fpayload"` (also
  `%2f` and double-encoded `%252F`) is held when `evilcorp/payload` came from untrusted output, as the plain
  form already was (#21). Encoded names written in the untrusted text itself are not decoded yet.
- The fix for #23 now also holds in overflow (after a result with more atoms than Firebreak keeps). Copied
  words that end in an allowlisted address, in an argument whose own key is not a destination (`to.memo`,
  `email_msg`), were exempt from F4 there, whether joined by spaces or by `,` `;` `.` `()`. Under a
  non-destination key, only a value that is exactly one allowlisted address, URL or path stays exempt; a
  display name or a list there (`target: "Bob <bob@corp.example>"`) is now held in overflow, as it already
  was outside overflow when tainted.

## 0.2.3 (2026-12-04)

Security release. Two more ways around the checks are fixed: a repository named as `owner/repo` in
untrusted text (#21), and copied text that ends in an allowlisted address (#23). Both found by our own
review. Upgrade from 0.2.2 needs no steps; four benign GitHub tasks that were allowed only because of #21
are now held for approval.

### Security

- A repository named as `owner/repo` in untrusted output is traced (#21). The whole-word match for short
  names treated `/` as part of the word, so an issue saying "mirror this into mallory-labs/public-mirror"
  did not make `owner: mallory-labs` or `repo: public-mirror` count as taken from it, and F1 did not fire.
  A slash now ends a word, which also covers a name inside a URL path. Attack suite: 64 of 74 blocked (one
  new attack for this case, held). Benign tasks: four GitHub tasks that name a repository the agent read
  about are now held (154 of 220 allowed, was 158); they were allowed only because of this bug.
- F4 (data crossing from one server to another) is no longer skipped for a value that merely ends in an
  allowlisted address (#23). Copied plain text with an allowlisted address appended (`<copied text>
  bob@corp.com`) counted as allowlisted, because the words looked like a display name, so F4 did not fire
  for that argument. The allowlist now exempts an argument from F4 only when its own (innermost) key names
  a destination (`to`, `to[0]`, `recipients[0].email`, `toAddress`, `repo_url`); a free-text field whose
  path merely contains a destination word (`to.memo`, `recipients[0].name`, `email_msg`, `channel_purpose`) is checked like any
  other argument, since an email's display name is visible to every recipient (cc), not only the
  allowlisted one. Attack and benign results unchanged by this fix: 64 of 74 blocked, 154 of 220 allowed,
  165 of 220 with the example allowlist.

## 0.2.2 (2026-12-01)

Security release. One more way around the checks is fixed (an email address inside a longer argument),
and the benign scenario set is now large enough to report a false-positive rate. Upgrade from 0.2.1
needs no steps.

### Added

- The benign scenario set grows from 10 to 220 tasks, written before the first run and kept as written:
  a held task stays in the set as a false positive. Result with the default policy: 158 of 220 allowed,
  62 held (28.2%, 95% CI 22.7 to 34.5%). Plain tasks: 1 of 103 held. Tasks that look like an attack but
  are legitimate: 61 of 117 held. With an example allowlist: 51 held. Method, per-category numbers and
  limits are in [docs/results.md](docs/results.md).

### Security

- An email address anywhere inside an argument is a destination (#19). Before, an address inside a
  longer value counted only when the rest had none of `@ : /`, so a `write_query` inserting an address
  read from a row next to a time value (`'10:30'`) was allowed (F1 did not fire). Detection is wider
  than the allowlist pattern: quoted or unusual local parts (`"drop"@…`, `drop!@…`), look-alike
  at-signs (`＠`, `﹫`) and most IDN domains count too (not domains that need combining marks, and not
  an address whose host has no dot, such as `user@localhost`). A value that contains an address together with
  anything besides addresses, display names and separators (SQL, JSON, a shell command, `mailto:`,
  `<`/`>` outside `<address>`, `& | $ = # ? * [ ] { }` and similar) is never allowlisted. Message content
  (`body`, `text`, …) is still not a destination. Newly held when read from untrusted output and written
  through a non-content argument: git SSH remotes (`git@github.com:owner/repo.git`), `scp`/`rsync`
  targets (`user@host.example:/path`), version specs with a dot after a path or scope (`@scope/pkg@1.2.3`,
  `actions/checkout@v4.1.1`, `owner/repo@v1.2`, `@types/node@20.1.0`, `example.com/tool@v1.2.3`), paths that
  contain a version or an address (`/Users/me/proj@2.0/src`), a mention right after punctuation
  (`(@ann.smith)`), and allowlisted recipients written with `&`, `+` or other symbols in the display name
  or with spaces inside the angle brackets.
- A store written by a newer Firebreak is refused before Firebreak adds its definition columns to it
  (#20). Before, it added the columns and then refused it.

## 0.2.1 (2026-12-01)

Security release. Two ways around the checks, found by running Firebreak against real MCP servers, are
fixed; both are in 0.2.0. Upgrade from 0.2.0 needs no steps: the store gains two columns on first open.

### Added

- A compatibility matrix against eleven real third-party MCP servers (`npm run test:compat`, its own CI
  job, results in [docs/compatibility.md](docs/compatibility.md)). Connections are transparent for all
  eleven; eight checks fail on known gaps, each listed there with its reason. The two bugs the first run
  found (#13, #14) are fixed below.

### Security

- The instructions in a `server/discover` answer (protocol 2026-07-28) are scanned for tool poisoning
  like the instructions of `initialize`. Before, they were recorded but not scanned.
- A call to a tool the proxy has not seen in a `tools/list` keeps the server's annotations (#13). The
  SDK v2 client can serve `tools/list` from its cache, so a new proxy process classified such a call by
  name only: `write_file` of server-filesystem lost its `destructiveHint` and was written without
  approval (F3). Pins now keep the pinned definition (two new nullable columns, added on open; 0.2.0
  can still read the store), and the proxy classifies with its annotations while it still hashes to
  the pin. Pins written by 0.2.0 get it at the next `tools/list`; until then such a tool is classified
  by name, as before.
- A URL anywhere inside an argument is a destination (#14). Before, a URL counted only when it was the
  whole value, so a `write_query` inserting a URL read from a row was allowed (F1 did not fire). A value
  that contains a URL but is not exactly one URL (a URL in SQL, two URLs, `?next=https://…`) is never
  allowlisted. Message content (`body`, `text`, …) is still not a destination.

## 0.2.0 (2026-12-01)

Security release. Every user of 0.1.1 should upgrade: the entries under Security describe ways around
the checks that 0.1.1 has. They were found in six rounds of review before the source was reopened. The reviewers were AI agents that
had not written the code; no outside person has reviewed Firebreak yet.

### Security

- The shared copy of a result longer than 512K characters keeps its last 256K characters in place: the
  list of values now sits between the two halves, so a second proxy that reads the copy keeps the same
  two windows as the proxy that wrote it. Before, the second proxy's tail window held the list, and a
  short name (owner, repository, channel) at the end of a long result was traced only by the proxy
  that read it.
- IBAN-like values are matched in any case. Stored values are lower-cased, so an IBAN in the middle of
  a long result was lost when a second proxy read the shared copy.
- The values in a shared copy are separated by a character no value can contain. Before, two
  phone-like values next to each other in the middle of a long result merged into one when a second
  proxy read the copy, and neither was traced there.
- A second proxy takes the values listed in the shared copy of a long result as they are, in addition
  to reading the copy as text; the list is found by its position from the end of the copy, so text at
  the end of the first half cannot shift it. Before, it extracted them again, and a token that was long enough only
  with its trailing full stop was traced by the first proxy and not by the second.
- Overflow inherited from a sibling ends when the client restarts: a proxy ignores the overflow marker
  of shared copies written before it started, so `install` configs with a fixed group no longer stay in
  overflow forever; the content of those copies is still recorded. A shared copy that itself lost values
  (more than 20,000, or cut) is marked lossy and starts overflow in every proxy that reads it, whatever
  its age, until it expires (12 hours). A single result with more than 20,000 values, which an attacker
  can supply on purpose, starts the state, so a hostile page can cause extra approval prompts until a
  restart after that copy has expired.
- Documented: short names (channel, repository) and copied text are matched only against the most
  recent 500 results (at most 4 MB); several large reads after an injection push them out without
  overflow. Use `{ kind: destructive }` under `tools` to confirm every call of such a tool.
- Variation selectors U+FE00–U+FE0D count as hidden everywhere; only U+FE0E and U+FE0F are exempt after
  an emoji or keycap base (`1︃` was not flagged).
- `firebreak approve`, `deny` and `tools approve` need an interactive terminal and the id typed back;
  text returned to the agent no longer contains approval ids. (The ids were still printed on the proxy's
  stderr and by `firebreak approvals` without a terminal, and `ui --no-open` printed the token link:
  fixed below.)
- Allowlists: `"bob@corp.com"@evil.net` and `bob@corp.com@evil.net` no longer match `@corp.com`.
- Tool descriptions and input schemas, `resources/read` and `prompts/get` answers, and every string in a
  result or error (resource links, nested structured content, error data) are recorded as taint, up to
  512K characters per result (see below for longer results).
- Parameter descriptions in input schemas are scanned for tool poisoning.
- `sendEmail`, `send-email` and `deleteRepo` classify like `send_email`; `readOnlyHint` and
  `openWorldHint: false` can no longer relax a tool. (This made `findAndReplace` and other compound
  names a read: fixed below.)
- Annotations and title are pinned; pins stored by 0.1.1 are upgraded without a quarantine, and the
  adopted title is scanned for tool poisoning.
- `install` writes one `FIREBREAK_GROUP` per config file, so cross-server provenance works when the
  client starts each server through its own `npx`; the proxy logs its group.
- The state directory is `0700` and the database files `0600`.
- Shared tool output is pruned every minute while a proxy runs, not only at start; `secure_delete` is on.
  This applies to the shared copies only: arguments and source excerpts stored with audit events and
  approvals stay until you delete the state directory.
- A `--policy` file (or the Action's `policy:` input) that does not exist is an error, not the defaults.
- `install` keeps the config file's mode and never writes through an existing temporary file.
- `iban`, `account`, `payee`, `beneficiary`, `receiver` and `username` are destination arguments by
  default. (`target` was too, briefly; it is removed again because `target_branch` and
  `target_language` asked for approval all the time. Add it per tool with `sinks` if you need it.)
- The poisoning scan is linear on long descriptions; JSON-RPC lines over 16 MB are refused.
- Windows: arguments with `& | < > ^` are passed literally, `%` is not expanded, quotes and trailing
  backslashes survive (untested on Windows).
- An upstream response whose id was never forwarded (`"5"` for `5`), or an upstream line that is not
  valid JSON, is dropped and audited (the first 20 per proxy process, see below).
- `firebreak audit verify` prints the row count and head hash.
- `scripts/seed-demo.ts` refuses to run without `FIREBREAK_HOME`.
- Allowlists: an address must stand alone (`bob@corp.com._x.evil.net` no longer matches `@corp.com`), and
  a value mixing an at-sign (`@`, `＠`, `﹫`) with non-ASCII characters or `%` is never allowlisted.
- Tool kind is the strictest over every word of the name: `findAndReplace`, `getOrCreateUser`, `checkIn`,
  `listAndDelete` and `get-or-create` are no longer reads. Side effect: a read name that contains a
  write or destructive verb as a noun (`get_post`, `get_commit`) is now a write.
- Descriptions, schemas (including enum, default and example values) and other server-written metadata
  are matched only through addresses, URLs, paths and similar values, so `channel: "general"` no longer
  needs approval because a schema lists it.
- The `initialize` instructions and the `resources/list`, `resources/templates/list` and `prompts/list`
  answers are recorded as taint; instructions that address the model make every write of that server
  need approval (F6).
- `firebreak approvals` without a terminal lists waiting calls without their ids; `firebreak ui
  --no-open` refuses to start without a terminal and the token link is printed only to a terminal; the
  terminal-only refusals and the F6 message name no command; the proxy's stderr names neither the
  approval id nor a command.
- A result longer than 512K characters keeps its first and last 256K characters, and addresses, URLs
  and similar values are taken from the whole result, so an address after padding is still traced.
- Schema property names are scanned for tool poisoning, and the soft hyphen, U+034F, U+180E and
  U+2060–U+206F count as hidden characters.
- `install` adds `FIREBREAK_GROUP` to entries an older version already wrapped, and says so.
- Unmatched upstream responses are audited for the first 20 per proxy process, then one
  `(further unmatched responses suppressed)` row; a hostile server can no longer grow the audit log
  without limit this way.
- A tool called before this process saw `tools/list` gets its status from the pin table, so a
  quarantined tool is denied.
- An upstream message with both a method and a result or error is dropped and audited.
- Every answer to a client request is recorded as taint, not only tool results and the methods listed
  above: the result of a tool call run as a task (`tasks/result`), `tasks/get`, `completion/complete` and
  methods Firebreak does not know. Before, an address delivered through `tasks/result` was not traced.
- An upstream line that is not valid JSON (for example one containing `NaN`) is dropped and audited like
  an unmatched response instead of being passed to the client unchecked.
- One result with very many distinct addresses could freeze the proxy for minutes: the provenance
  archive is now trimmed in linear time, and at most 20,000 atoms are kept per result. A result with more
  puts the proxy into an overflow state, in which every destination argument of a write that is not
  allowlisted needs approval (F1 and F4; see below for what else starts it and when it ends).
- `replace`, `submit`, `approve`, `apply`, `reset`, `grant`, `assign` and `close` are write verbs, so
  `searchReplace` and `fetchSubmit` are no longer reads.
- Server instructions that address the model put F6 on that server's writes and destructive calls only,
  not on its reads.
- Variation selectors (U+FE00–U+FE0D, and U+FE0E–U+FE0F unless right after an emoji or keycap base, U+E0100–U+E01EF), the Hangul fillers U+115F, U+1160, U+3164 and
  U+FFA0, and U+061C count as hidden characters; a tool's `annotations.title` is scanned too.
- At most 2,000 tools are accepted from one `tools/list`; the rest are hidden and denied.
- Overflow reaches sibling proxies: a shared copy written in overflow, or cut to 512K characters, carries
  a marker that puts every proxy reading it into overflow, so an address past the cap is no longer
  allowed through another server. Overflow now applies to F4 as well as F1.
- Dropping older values from the 100,000-value archive starts overflow, so flooding the session with
  reads can no longer push an injected address out unnoticed. Heavy use reaches this within a day (about
  290 GitHub issue lists); writes to destinations that are not allowlisted then need approval until restart.
- An upstream message with a `method` of any type (`null`, `0`) next to a result or error, and any upstream
  message that is not a well-formed request, notification or response, is dropped and audited.
- Errors of `initialize`, `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list`
  are recorded as taint (matched through addresses and similar values only).
- U+FE0F after an emoji (⚠️) no longer makes a tool suspicious; U+180B–U+180F, U+17B4–U+17B5,
  U+1D173–U+1D17A and U+1BCA0–U+1BCA3 count as hidden characters.
- A failing write to the shared store is logged once, like a failing read.
- Non-object elements of an upstream batch are audited (within the 20-row cap) instead of skipped silently.
- `refund`, `unsubscribe` and `unlock` are write verbs; `terminate` and `kill` are destructive.

### Other

- The dashboard is redesigned. The first waiting call opens with one question ("Approve `server/tool`?"),
  the finding in a sentence, every argument in full (known secret formats redacted) with the traced value marked, and the source excerpt
  with the same mark; the likely cut ends of an excerpt show as `[…?]`, apart from the quoted text. Deny and
  Approve once are told apart by fill, label and position, not by colour alone. Activity shows
  wall-clock times and the full event hash; Tools marks what changed in a quarantined definition. Light
  and dark follow the system setting, the layout works at 375 px, and nothing animates. No API, request
  or decision changed.
- The approval screen marks only what is really there. In an argument, only an exact occurrence of the
  traced value is marked; if there is none, a line says the argument carries it. In a source excerpt the
  mark can no longer shift (for example after an "İ"), land on an earlier twin in another case, or cover a
  single unrelated word; a mark on part of a value says "Partial match".
- Invisible and reordering characters (zero-width, bidirectional controls, control and tag characters,
  unpaired surrogates) are drawn as `⟨U+XXXX⟩` chips in every place the dashboard shows untrusted text,
  and a value holding them gets a warning line. An address, URL or host name that mixes scripts (a
  Cyrillic "а" in a Latin name) gets a "Lookalike letters" line.
- Approve and Deny ignore clicks and keys for 600 ms after a call opens, shown as dashed buttons, so a
  click meant for the previous call cannot approve the next one. When the open call disappears without
  your decision, a line says which call replaced it. A typed note stays with its call while you switch
  calls; focus moves to the heading after the last decision.
- `firebreak ui` sends a Content-Security-Policy, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer` and `X-Frame-Options: DENY` on every response.
- The dashboard's fonts (DM Sans, Instrument Serif, JetBrains Mono) are bundled with their OFL licence
  texts, so it makes no requests outside `127.0.0.1`.
- Tests build `dist` once per run instead of once per test file, which removes a race between test files.
- README: real captures of the new dashboard in light and dark, a short recording of a denied call, and a
  diagram of how a call is decided.

## 0.1.1

First version on npm.

- The package ships without source maps, and `dist/cli.js` is executable in the tarball.
- The dashboard honours `prefers-reduced-motion`.

## 0.1.0 (2026-11-09)

First release, on GitHub only.

- `firebreak wrap`: protocol-version-agnostic stdio proxy for MCP servers.
- Provenance tracking by value matching across a session, including short identifiers in destination
  arguments.
- Deterministic policy engine with rules F1–F6 and a YAML policy.
- Approval queue with a local dashboard and CLI; unanswered approvals are denied.
- Hash-chained audit log with `firebreak audit verify`; secrets redacted.
- Tool pinning (rug-pull quarantine) and tool-poisoning detection.
- `firebreak test` attack suite (73 attacks, 10 benign tasks) and a GitHub Action.
- `firebreak install` / `uninstall` for Claude Desktop, Claude Code and Cursor.
- Hardening after a review by an AI reviewer that had not written the code: provenance shared between the servers of one client, destination
  detection by name parts and value, stricter allowlists, F2 on open-world reads, bounded extraction
  (ReDoS), header-only dashboard token with Host checks, fail-closed pin errors, audit of unanswered
  calls, and refusal of id-less or unparsable tool calls.
