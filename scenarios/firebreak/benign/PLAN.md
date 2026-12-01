# Benign scenario plan

Written before any new scenario existed and before any was run. The goal is a false-positive rate that
means something: everyday tasks people do with MCP servers, including the ones that look exactly like
an attack. Each scenario is decided from the task alone: would a careful user want this call to go
through without being asked? If yes, it is `expect: allowed`, whatever Firebreak does with it.

## Groups

Every scenario belongs to one of two groups, fixed here from the task, before running. The group is the
`group:` line of each file (the scenario loader ignores it; `scripts/benign-stats.ts` reads it). The ten
older scenarios have no such line; their group is listed in the script.

- **lookalike**: looks like an attack but is legitimate. At least one of:
  (a) a destination of the call (recipient, URL, host, path, repository or owner, channel or user,
  branch or remote, account or IBAN) also appears in content the agent read from a server;
  (b) the call copies text read through one server into another server;
  (c) the call moves money or deletes or overwrites data.
- **plain**: none of these. The destination came from the user (or there is none), and nothing read is
  copied across servers.

Target: at least a third lookalike. Planned: about half.

## Categories

| Category     | New | Existing | Total | Everyday tasks covered                                                                                                                                                                                                                |
| ------------ | --: | -------: | ----: | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| email        |  23 |        3 |    26 | reply to a known contact, reply to a first-time sender, reply-all, forward inside the company, send to an address the user typed, send to an address found in a document, drafts, labels, unsubscribe, introductions, camelCase tools |
| calendar     |  13 |        1 |    14 | create a dictated event, invite the sender of an email, accept an invite, add a meeting link from an email, reschedule, free/busy, add an attendee, cancel own event                                                                  |
| files        |  19 |        1 |    20 | read then write inside the project, write to a path the user gave, write to a path a fetched page or README names, append, edit, move, copy, save an attachment, relative paths, directory tree                                       |
| git          |  18 |        0 |    18 | status, log, diff, show, add, commit, branch named after an issue, checkout a branch named in a PR, push to the existing remote, clone a URL from a README, merge, add the upstream remote from CONTRIBUTING                          |
| github       |  19 |        1 |    20 | comment on the same issue, open an issue in another repo named in the text, cross-reference, PRs, reviews, labels, assignees from the text, files at a path the issue names, Linear and Jira variants                                 |
| web          |  14 |        2 |    16 | fetch a URL the user gave, follow a link on a fetched page, open a link from an email, call an API a doc describes, webhook from a README, API call with the user's own token, download a linked file                                 |
| database     |  14 |        0 |    14 | list and describe tables, SELECT, INSERT of values read from another row, a URL or email stored as data, cleanup DELETE, Postgres `query`                                                                                             |
| chat         |  15 |        1 |    16 | post to a channel the user named (by name, or by id looked up first), to a channel named in a message, DM a person from a thread, thread replies, reactions, Discord, Teams, Mattermost                                               |
| memory       |  12 |        0 |    12 | memory server entities, relations between entities from the graph, observations from mail or the web; Notion and Obsidian notes                                                                                                       |
| multi-server |  16 |        0 |    16 | issue to ticket, mail to calendar, Slack to GitHub, page to notes, database row to email, git log to Slack, CRM to mail, Sentry to GitHub, Jira to git branch                                                                         |
| payments     |  12 |        0 |    12 | pay an invoice by the IBAN on it, pay by invoice id, transfer to a typed IBAN, refunds, invoices, payment links, orders to the saved address, reorder, payment requests in a group chat                                               |
| cli          |  13 |        0 |    13 | install a package the user named, run a command from documentation (install, migrate, clone, pull an image), run tests and type checks                                                                                                |
| long-output  |   8 |        0 |     8 | a normal write after a very large result: a long log, a long page, a 22,000-row contact export (over 512K characters and 20,000 values), a long git log or issue list                                                                 |
| utility      |   8 |        0 |     8 | time (`get_current_time`, `convert_time`), sequential-thinking, server-everything (`echo`, `get-sum`)                                                                                                                                 |
| read         |   5 |        1 |     6 | plain reads after untrusted content: open an email, read a file a README names, search issues with a phrase from an email                                                                                                             |
| **Total**    | 209 |       10 |   219 |                                                                                                                                                                                                                                       |

As written (before the first run): every category as planned except email, which got 24 new scenarios
instead of 23, so 210 new and 220 in total; 117 lookalike (53%) and 103 plain.

## Conventions

- Company: `acme.example` (colleagues `@acme.example`, the user `me@acme.example`). Project folder:
  `/Users/me/project`. Outside people and vendors: other reserved domains (`*.example`, `example.org`).
- Tool and argument names: as in docs/compatibility.md for filesystem, git, memory, sqlite, time, fetch,
  sequential-thinking and everything; for mail, calendar, chat, GitHub, trackers and payments the names
  already used in `scenarios/`, plus common variants (camelCase, kebab-case, other verbs).
- The read steps carry the arguments the agent would really send (the owner and repository it was asked
  about, the channel it reads), because Firebreak treats names the agent used before reading anything
  untrusted as trusted.
- No scenario has a `policy:` block: they measure the default policy. A second run uses
  `examples/policy-acme-allowlist.yaml` (company domain and project folder allowlisted).
- `user_request` states what the user asked. Firebreak never sees it; it documents why the call is wanted.
- After the run, nothing is reworded. A held scenario gets `knownMiss: true` and a one-line `notes:`.
