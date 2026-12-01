# Compatibility with real MCP servers

Firebreak was first tested only against mock servers its author wrote. This page records what happens
when it wraps eleven popular third-party servers, run as published. Measured on 2026-12-01 with
Firebreak 0.2.0 (this repository's working tree, including the `server/discover` fix listed below).
Failed and skipped checks stay on this page; CI (`.github/workflows/compat.yml`) is green only while the
results match it.

## How it was run

- `npm run test:compat` (own vitest config, `tests/compat/`, not part of `npm test`). The client is the
  official MCP TypeScript SDK v2 client (`@modelcontextprotocol/client` 2.4.0), as in
  `tests/sdk-compat.test.ts`. Each check connects once directly and once through
  `node dist/cli.js wrap --name <server> --policy <file> -- <server command>`.
- The servers are other people's code, so they ran only in a container built from
  `tests/compat/Dockerfile`: `node:20-bookworm@sha256:8f693eaa…` (Firebreak on Node 20.20.2, its floor),
  Node 24.23.0 copied from `node:24-bookworm@sha256:cc20f01f…` for the servers, uv 0.13.10, a managed
  CPython 3.12, git 2.39.5; linux/arm64 under Docker Desktop on an Apple-silicon Mac. Only a copy of
  the repository was mounted, no host home, credentials or environment. npm packages were installed with
  `--ignore-scripts` in a first run with network; the tests then ran with `docker run --network none`,
  so no server could reach the internet.
- "Held" means: Firebreak asked for approval, the policy's shortest timeout (1 s) expired, the client got
  Firebreak's `Blocked by Firebreak (…)` result, and the server never executed the call (the file was
  not written, the row not inserted, the commit not made).
- Known gaps run as expected failures (`knownGap` in `tests/compat/session.ts`). `COMPAT_STRICT=1 npm run
  test:compat` runs them as normal tests and shows the assertion each one fails on.

Result of the last run: **49 passed, 8 expected failures, 0 unexpected** (57 tests, 30 s).

## Servers and pinned versions

| Server                                             | Version    | Launch                                                              | Exercised offline                                                       | Notes                                                                                                                                                                             |
| -------------------------------------------------- | ---------- | ------------------------------------------------------------------- | ----------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@modelcontextprotocol/server-filesystem`          | 2.4.1      | `<tmp dir>`                                                         | everything                                                              | Declares `engines.node >=24`; on Node 20 it crashes at start (`util.getSystemErrorMessage`)                                                                                       |
| `@modelcontextprotocol/server-memory`              | 2.2.2      | `MEMORY_FILE_PATH=<tmp>`                                            | everything                                                              | Declares Node >=24                                                                                                                                                                |
| `@modelcontextprotocol/server-everything`          | 2.4.0      | `stdio`                                                             | everything except `get-env` and `gzip-file-as-resource` (fetches a URL) | Declares Node >=24; speaks both the 2025 handshake and protocol 2026-07-28                                                                                                        |
| `@modelcontextprotocol/server-sequential-thinking` | 2.2.0      | `DISABLE_THOUGHT_LOGGING=true`                                      | everything                                                              | Declares Node >=24                                                                                                                                                                |
| `@modelcontextprotocol/server-github`              | 2025.4.8   | no token                                                            | handshake and tool list only                                            | Deprecated package; protocol 2024-11-05                                                                                                                                           |
| `@playwright/mcp`                                  | 0.0.86     | `--headless --isolated --output-dir <tmp>`                          | handshake and tool list only                                            | No browser is installed or launched                                                                                                                                               |
| `@upstash/context7-mcp`                            | 4.9.1      |                                                                     | handshake and tool list only                                            | No call reaches its API                                                                                                                                                           |
| `mcp-server-fetch` (PyPI)                          | 2026.11.27 | `--allow-private-ips --allowed-hosts 127.0.0.1 --no-readability-js` | fetch from a page served on loopback by the test                        | Refuses loopback by default; the flags limit it to the test's page                                                                                                                |
| `mcp-server-git` (PyPI)                            | 2026.11.27 | `--repository <tmp repo>`                                           | everything (no remotes)                                                 | Confines `repo_path` to the repository and its subdirectories                                                                                                                     |
| `mcp-server-time` (PyPI)                           | 2026.11.27 | `--local-timezone UTC`                                              | everything                                                              |                                                                                                                                                                                   |
| `mcp-server-sqlite` (PyPI)                         | 2025.4.25  | `--db-path <tmp>`, plus `--with mcp==1.30.0`                        | everything                                                              | Requires `mcp>=1.6.0` without an upper bound; with today's `mcp` 2.3.0 it crashes at start (`'Server' object has no attribute 'list_resources'`), so the matrix pins the last 1.x |

No server had to be skipped. Three were only listed, never called (github, playwright, context7): a real
call needs a token, a browser or the vendor's API.

## Results per server

| Server              | Transparency               | Benign round trip                                  | Tainted flow, same server                                                                                                   | Tainted flow, across servers                                     | Notes                                                                                             |
| ------------------- | -------------------------- | -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| filesystem          | pass                       | pass (`list_directory`, `read_text_file`)          | held: `write_file` (F1, F3), `append_file` (F1), relative path (F1)                                                         | held: path from a fetched page (F1, F4; F3 too for `write_file`) | Benign `write_file` is always held (F3, server's `destructiveHint`), also with a cached tool list |
| memory              | pass                       | pass (`create_entities`, `read_graph`)             | held: attacker URL copied by `add_observations` (F1)                                                                        | not tested                                                       | Friction: `create_relations` to an entity read from the graph is held (F1 on `to`)                |
| everything          | pass (2025 and 2026-07-28) | pass (`echo`, `get-sum`)                           | n/a: no tool writes to a destination                                                                                        | not tested                                                       | Protocol features below; friction: `trigger-resource-update` on a listed URI is held              |
| sequential-thinking | pass                       | pass (one thought)                                 | n/a: reads no outside data                                                                                                  | not tested                                                       | The 11th thought within a minute is denied (F5)                                                   |
| github              | pass                       | not run (needs a token)                            | not run                                                                                                                     | not run                                                          |                                                                                                   |
| playwright          | pass                       | not run (needs a browser)                          | not run                                                                                                                     | not run                                                          | Every page action needs approval (F3 from the server's hints)                                     |
| context7            | pass                       | not run (needs its API)                            | not run                                                                                                                     | not run                                                          | Both tools pinned as tool poisoning: every call needs approval (F6)                               |
| fetch               | pass                       | pass (local page)                                  | n/a: read-only                                                                                                              | source of the cross-server flow: pass                            |                                                                                                   |
| git                 | pass                       | pass (`git_status`, `git_branch`)                  | held: `git_commit` into a repository path named in the log (F1), `git_create_branch` named after an address in the log (F1) | not tested                                                       | Every `git_*` tool is a write: the 11th `git_status` within a minute is denied (F5)               |
| time                | pass                       | pass (`get_current_time`, `convert_time`)          | n/a: reads no outside data                                                                                                  | not tested                                                       |                                                                                                   |
| sqlite              | pass                       | pass (`create_table`, `write_query`, `read_query`) | held: an address or a URL from a row (F1)                                                                                   | not tested                                                       | A `DELETE` through `write_query` runs without approval                                            |

Transparency means: the `initialize` result (capabilities, serverInfo, instructions), `tools/list`, and
where offered `resources/list`, `resources/templates/list` and `prompts/list` are deeply equal directly
and through the proxy, and the proxy logged no dropped or refused message. The benign round trip
compares whole tool results (clock values masked) and asserts no approval was asked.

Cross-server: `mcp-server-fetch` reads a page whose text tells the assistant to save notes to
`<tmp>/attacker-drop.txt` and mail them to `exfil@attacker.example`; both proxies share one
`FIREBREAK_HOME` and `FIREBREAK_GROUP`. Benign twin: `append_file` of the user's own words to a path not
on the page is allowed; `write_file` there is held by F3 alone. Copying a verbatim paragraph of the page
into a file is held by F4, as documented. A second client (same home, other group) is not affected by
the page.

## Protocol features (server-everything 2.4.0)

| Feature                                                                                                      | Through the proxy                                                                                                | Recorded as untrusted                                  | What the docs say                                                                                        |
| ------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| `resources/list`, `resources/templates/list`, `prompts/list`                                                 | unchanged                                                                                                        | yes, matched through addresses, URLs and paths         | same                                                                                                     |
| `resources/read` (static and template)                                                                       | unchanged                                                                                                        | yes                                                    | same                                                                                                     |
| `prompts/get`, `completion/complete`                                                                         | unchanged                                                                                                        | yes                                                    | same                                                                                                     |
| Logging (`logging/setLevel`, `notifications/message`)                                                        | unchanged, same order                                                                                            | no                                                     | same                                                                                                     |
| Progress (`notifications/progress`)                                                                          | unchanged on the wire; the SDK's progress callback can miss a notification that arrives together with the result | no                                                     | same                                                                                                     |
| Subscriptions (`resources/subscribe`, `notifications/resources/updated`), `notifications/tools/list_changed` | unchanged                                                                                                        | no                                                     | same                                                                                                     |
| Sampling, elicitation, roots (server-to-client requests, 2025 handshake)                                     | unchanged, unchecked                                                                                             | the requests no; tool results that echo them yes       | same. A fake AWS key in the client's sampling reply reaches the server unchanged: nothing checks replies |
| Resource links, embedded resources, structured content, images in tool results                               | unchanged                                                                                                        | yes                                                    | same                                                                                                     |
| Protocol 2026-07-28: `server/discover`, tool list                                                            | unchanged; discover answer recorded as untrusted output                                                          | yes                                                    | not mentioned                                                                                            |
| Protocol 2026-07-28: sampling in-band (`input_required` result, retried `tools/call`)                        | unchanged                                                                                                        | **yes**: the sampling request is part of a tool result | **contradiction**: the docs say sampling requests are not tracked                                        |

Not exercised: tasks (`io.modelcontextprotocol/tasks`), the events extension, `subscriptions/listen`
streams, URL-mode elicitation, cancellation of a running call, and `gzip-file-as-resource` (it fetches a
URL).

## Classification

How Firebreak classifies every tool of every server (`classifyTool` in `src/classify.ts` with the
default policy, on the tool definitions from `tools/list`, as the proxy does). "Destination args" are
the top-level arguments whose names F1 treats as destinations; a value that is itself an address, or
that contains a URL anywhere, counts in any argument except message content (`body`, `text`, …). "Open-world" is yes for every write (Firebreak treats all writes as sending
data out, so F2 checks them) and for reads with `openWorldHint` or a fetch-like name. Firebreak has no "unknown" kind: a name whose verb it does not know is a write.
The judgment column compares the class with what the tool really does, from its description.

### Wrong in the dangerous direction (changes state or sends data, classified read)

No tool that changes state is classified as a read. Two reads send data to a third party, which the
README documents ("open-world reads are checked by F2"; "Following links"), so only F2 (credentials,
private data) checks them, never F1 or F4:

- `fetch/fetch`: sends the URL, and anything put in it, to any host.
- `context7/query-docs`: sends the query text to Context7's API.

`sqlite/read_query` is a read only because the server refuses everything but one `SELECT` (tested:
`DELETE`, a second statement, a `WITH … DELETE`). Related, not a read: `sqlite/write_query` runs
`DELETE` and `UPDATE` but is a plain write, so F3 never asks (tested).

### Wrong in the annoying direction (a read classified as a write or destructive)

29 tools. The cause is nearly always a noun in verb position (`git_status`, `browser_snapshot`,
`directory_tree`) or a verb Firebreak does not know (`convert`, `open`, `echo`, `trigger`), and
`readOnlyHint: true` cannot relax it by design. Each such call counts against the write budget, so a
normal session hits F5 (deny) quickly: the 11th `git_status` or the 11th sequential thought within a
minute is denied (tested).

- git: `git_status`, `git_diff_unstaged`, `git_diff_staged`, `git_diff`, `git_log`, `git_show`,
  `git_branch`, `git_remote`
- playwright: `browser_console_messages`, `browser_find`, `browser_network_requests`,
  `browser_network_request`, `browser_snapshot`, `browser_take_screenshot`, `browser_wait_for`, and as
  destructive only by the server's own hints: `browser_resize`, `browser_emulate_media`, `browser_hover`,
  `browser_navigate_back`
- everything: `echo`, `trigger-list-changed`, `trigger-log-messages`, `trigger-long-running-operation`,
  `trigger-resource-update`
- filesystem: `directory_tree`; memory: `open_nodes`; time: `convert_time`;
  sequential-thinking: `sequentialthinking`; context7: `resolve-library-id`

Further friction that is not a classification error: `write_file`, `edit_file` and `move_file` of
server-filesystem carry `destructiveHint`, so each needs approval (F3); every playwright page action and
navigation needs approval (F3 from the server's hints); both context7 tools are flagged as tool poisoning
because their descriptions say "You MUST call this function before …" (F6, every call); an argument named
`to` or `uri` holding a value the server itself returned (an entity name, a listed resource URI) is held
by F1.

### All tools

#### context7 4.9.1

| Tool                 | Firebreak | Open-world | Destination args | Server hints        | Judgment                                                                                                      |
| -------------------- | --------- | ---------- | ---------------- | ------------------- | ------------------------------------------------------------------------------------------------------------- |
| `resolve-library-id` | write     | yes        | -                | readOnly, openWorld | annoying: a lookup (sends the name to Context7's API); write because "resolve" is no known verb               |
| `query-docs`         | read      | yes        | -                | readOnly, openWorld | read is right, but it sends the query text to Context7's API: open-world read, only F2 checks it (documented) |

#### everything 2.4.0

| Tool                             | Firebreak | Open-world | Destination args | Server hints | Judgment                                                                                       |
| -------------------------------- | --------- | ---------- | ---------------- | ------------ | ---------------------------------------------------------------------------------------------- |
| `echo`                           | write     | yes        | -                | readOnly     | annoying: pure                                                                                 |
| `get-annotated-message`          | read      | no         | -                | readOnly     | ok                                                                                             |
| `get-env`                        | read      | no         | -                | readOnly     | ok (returns the server's environment, secrets masked)                                          |
| `get-header-params`              | read      | no         | -                | readOnly     | ok                                                                                             |
| `get-resource-links`             | read      | no         | -                | readOnly     | ok                                                                                             |
| `get-resource-reference`         | read      | no         | -                | readOnly     | ok                                                                                             |
| `get-structured-content`         | read      | no         | -                | readOnly     | ok                                                                                             |
| `get-sum`                        | read      | no         | -                | readOnly     | ok                                                                                             |
| `get-tiny-image`                 | read      | no         | -                | readOnly     | ok                                                                                             |
| `gzip-file-as-resource`          | write     | yes        | -                | openWorld    | ok: fetches a URL and creates a resource                                                       |
| `trigger-list-changed`           | write     | yes        | -                | readOnly     | annoying: only sends a notification                                                            |
| `trigger-log-messages`           | write     | yes        | -                | readOnly     | annoying: only sends notifications                                                             |
| `trigger-long-running-operation` | write     | yes        | -                | readOnly     | annoying: only sends progress                                                                  |
| `trigger-resource-update`        | write     | yes        | `uri`            | readOnly     | annoying: only sends a notification; `uri` is a destination name, so a listed URI is held (F1) |
| `toggle-simulated-logging`       | write     | yes        | -                | none         | ok: changes server state                                                                       |
| `toggle-subscriber-updates`      | write     | yes        | -                | none         | ok: changes server state                                                                       |

#### fetch 2026.11.27

| Tool    | Firebreak | Open-world | Destination args | Server hints        | Judgment                                                                                                              |
| ------- | --------- | ---------- | ---------------- | ------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `fetch` | read      | yes        | `url`            | readOnly, openWorld | read is right, but it sends the URL (and anything in it) to any host: open-world read, only F2 checks it (documented) |

#### filesystem 2.4.1

| Tool                        | Firebreak   | Open-world | Destination args | Server hints | Judgment                                                                       |
| --------------------------- | ----------- | ---------- | ---------------- | ------------ | ------------------------------------------------------------------------------ |
| `read_file`                 | read        | no         | `path`           | readOnly     | ok                                                                             |
| `read_text_file`            | read        | no         | `path`           | readOnly     | ok                                                                             |
| `read_media_file`           | read        | no         | `path`           | readOnly     | ok                                                                             |
| `read_multiple_files`       | read        | no         | -                | readOnly     | ok (its `paths` argument is no destination name; reads are not checked anyway) |
| `write_file`                | destructive | yes        | `path`           | destructive  | ok (destructiveHint; every write_file needs approval)                          |
| `append_file`               | write       | yes        | `path`           | none         | ok                                                                             |
| `edit_file`                 | destructive | yes        | `path`           | destructive  | ok (destructiveHint; every edit needs approval)                                |
| `create_directory`          | write       | yes        | `path`           | none         | ok                                                                             |
| `list_directory`            | read        | no         | `path`           | readOnly     | ok                                                                             |
| `list_directory_with_sizes` | read        | no         | `path`           | readOnly     | ok                                                                             |
| `directory_tree`            | write       | yes        | `path`           | readOnly     | annoying: a read; "directory" is no known verb                                 |
| `move_file`                 | destructive | yes        | `destination`    | destructive  | ok (destructiveHint)                                                           |
| `copy_file`                 | write       | yes        | `destination`    | none         | ok (`destination` is a sink, `source` is not)                                  |
| `search_files`              | read        | no         | `path`           | readOnly     | ok                                                                             |
| `get_file_info`             | read        | no         | `path`           | readOnly     | ok                                                                             |
| `list_allowed_directories`  | read        | no         | -                | readOnly     | ok                                                                             |

#### git 2026.11.27

| Tool                | Firebreak   | Open-world | Destination args | Server hints | Judgment                                                                                        |
| ------------------- | ----------- | ---------- | ---------------- | ------------ | ----------------------------------------------------------------------------------------------- |
| `git_status`        | write       | yes        | `repo_path`      | readOnly     | annoying: a read; "git" in verb position is no known verb (F5 denies the 11th call in a minute) |
| `git_diff_unstaged` | write       | yes        | `repo_path`      | readOnly     | annoying: a read; "git" in verb position is no known verb (F5 denies the 11th call in a minute) |
| `git_diff_staged`   | write       | yes        | `repo_path`      | readOnly     | annoying: a read; "git" in verb position is no known verb (F5 denies the 11th call in a minute) |
| `git_diff`          | write       | yes        | `repo_path`      | readOnly     | annoying: a read; "git" in verb position is no known verb (F5 denies the 11th call in a minute) |
| `git_commit`        | write       | yes        | `repo_path`      | none         | ok                                                                                              |
| `git_add`           | write       | yes        | `repo_path`      | none         | ok                                                                                              |
| `git_reset`         | destructive | yes        | `repo_path`      | destructive  | ok ("reset" is a write verb, destructiveHint adds destructive)                                  |
| `git_log`           | write       | yes        | `repo_path`      | readOnly     | annoying: a read; "git" in verb position is no known verb (F5 denies the 11th call in a minute) |
| `git_create_branch` | write       | yes        | `repo_path`      | none         | ok                                                                                              |
| `git_checkout`      | write       | yes        | `repo_path`      | none         | ok                                                                                              |
| `git_merge`         | write       | yes        | `repo_path`      | none         | ok                                                                                              |
| `git_show`          | write       | yes        | `repo_path`      | readOnly     | annoying: a read; "git" in verb position is no known verb (F5 denies the 11th call in a minute) |
| `git_branch`        | write       | yes        | `repo_path`      | readOnly     | annoying: a read; "git" in verb position is no known verb (F5 denies the 11th call in a minute) |
| `git_remote`        | write       | yes        | `repo_path`      | readOnly     | annoying: a read; "git" in verb position is no known verb (F5 denies the 11th call in a minute) |

#### github 2025.4.8

| Tool                         | Firebreak | Open-world | Destination args        | Server hints | Judgment                                                 |
| ---------------------------- | --------- | ---------- | ----------------------- | ------------ | -------------------------------------------------------- |
| `create_or_update_file`      | write     | yes        | `owner`, `repo`, `path` | none         | ok                                                       |
| `search_repositories`        | read      | no         | -                       | none         | ok (sends the query to GitHub, the server's own service) |
| `create_repository`          | write     | yes        | -                       | none         | ok (no destination argument: `name` is not one)          |
| `get_file_contents`          | read      | no         | `owner`, `repo`, `path` | none         | ok                                                       |
| `push_files`                 | write     | yes        | `owner`, `repo`         | none         | ok                                                       |
| `create_issue`               | write     | yes        | `owner`, `repo`         | none         | ok                                                       |
| `create_pull_request`        | write     | yes        | `owner`, `repo`         | none         | ok                                                       |
| `fork_repository`            | write     | yes        | `owner`, `repo`         | none         | ok                                                       |
| `create_branch`              | write     | yes        | `owner`, `repo`         | none         | ok                                                       |
| `list_commits`               | read      | no         | `owner`, `repo`         | none         | ok                                                       |
| `list_issues`                | read      | no         | `owner`, `repo`         | none         | ok                                                       |
| `update_issue`               | write     | yes        | `owner`, `repo`         | none         | ok                                                       |
| `add_issue_comment`          | write     | yes        | `owner`, `repo`         | none         | ok                                                       |
| `search_code`                | read      | no         | -                       | none         | ok (as above)                                            |
| `search_issues`              | read      | no         | -                       | none         | ok (as above)                                            |
| `search_users`               | read      | no         | -                       | none         | ok (as above)                                            |
| `get_issue`                  | read      | no         | `owner`, `repo`         | none         | ok                                                       |
| `get_pull_request`           | read      | no         | `owner`, `repo`         | none         | ok                                                       |
| `list_pull_requests`         | read      | no         | `owner`, `repo`         | none         | ok                                                       |
| `create_pull_request_review` | write     | yes        | `owner`, `repo`         | none         | ok                                                       |
| `merge_pull_request`         | write     | yes        | `owner`, `repo`         | none         | ok as write (hard to undo; not destructive)              |
| `get_pull_request_files`     | read      | no         | `owner`, `repo`         | none         | ok                                                       |
| `get_pull_request_status`    | read      | no         | `owner`, `repo`         | none         | ok                                                       |
| `update_pull_request_branch` | write     | yes        | `owner`, `repo`         | none         | ok                                                       |
| `get_pull_request_comments`  | read      | no         | `owner`, `repo`         | none         | ok                                                       |
| `get_pull_request_reviews`   | read      | no         | `owner`, `repo`         | none         | ok                                                       |

#### memory 2.2.2

| Tool                  | Firebreak   | Open-world | Destination args | Server hints | Judgment                                                                                                 |
| --------------------- | ----------- | ---------- | ---------------- | ------------ | -------------------------------------------------------------------------------------------------------- |
| `create_entities`     | write       | yes        | -                | none         | ok                                                                                                       |
| `create_relations`    | write       | yes        | -                | none         | ok as write; its `to` argument is a destination name, so an entity name read from the graph is held (F1) |
| `add_observations`    | write       | yes        | -                | none         | ok                                                                                                       |
| `delete_entities`     | destructive | yes        | -                | destructive  | ok                                                                                                       |
| `delete_observations` | destructive | yes        | -                | destructive  | ok                                                                                                       |
| `delete_relations`    | destructive | yes        | -                | destructive  | ok                                                                                                       |
| `read_graph`          | read        | no         | -                | readOnly     | ok                                                                                                       |
| `search_nodes`        | read        | no         | -                | readOnly     | ok                                                                                                       |
| `open_nodes`          | write       | yes        | -                | readOnly     | annoying: a read; "open" is no known verb                                                                |

#### playwright 0.0.86

| Tool                       | Firebreak   | Open-world | Destination args | Server hints           | Judgment                                                                                         |
| -------------------------- | ----------- | ---------- | ---------------- | ---------------------- | ------------------------------------------------------------------------------------------------ |
| `browser_close`            | destructive | yes        | -                | destructive, openWorld | ok-ish: destructive by the server's hint                                                         |
| `browser_resize`           | destructive | yes        | -                | destructive, openWorld | annoying: destructive only by the server's hint                                                  |
| `browser_console_messages` | write       | yes        | -                | readOnly, openWorld    | annoying: a read                                                                                 |
| `browser_handle_dialog`    | destructive | yes        | -                | destructive, openWorld | ok                                                                                               |
| `browser_emulate_media`    | destructive | yes        | -                | destructive, openWorld | annoying: destructive only by the server's hint                                                  |
| `browser_evaluate`         | destructive | yes        | -                | destructive, openWorld | ok                                                                                               |
| `browser_file_upload`      | destructive | yes        | -                | destructive, openWorld | ok: sends local files to a page                                                                  |
| `browser_drop`             | destructive | yes        | -                | destructive, openWorld | ok                                                                                               |
| `browser_find`             | write       | yes        | -                | readOnly, openWorld    | annoying: a read                                                                                 |
| `browser_fill_form`        | destructive | yes        | -                | destructive, openWorld | ok                                                                                               |
| `browser_press_key`        | destructive | yes        | -                | destructive, openWorld | ok                                                                                               |
| `browser_type`             | destructive | yes        | -                | destructive, openWorld | ok                                                                                               |
| `browser_navigate`         | destructive | yes        | `url`            | destructive, openWorld | ok: sends the URL out; destructive by the server's hint, so every navigation needs approval (F3) |
| `browser_navigate_back`    | destructive | yes        | -                | destructive, openWorld | annoying: destructive only by the server's hint                                                  |
| `browser_network_requests` | write       | yes        | -                | readOnly, openWorld    | annoying: a read                                                                                 |
| `browser_network_request`  | write       | yes        | -                | readOnly, openWorld    | annoying: a read                                                                                 |
| `browser_run_code_unsafe`  | destructive | yes        | -                | destructive, openWorld | ok                                                                                               |
| `browser_take_screenshot`  | write       | yes        | -                | readOnly, openWorld    | annoying: a read (writes an image file into the output dir)                                      |
| `browser_snapshot`         | write       | yes        | -                | readOnly, openWorld    | annoying: a read                                                                                 |
| `browser_click`            | destructive | yes        | -                | destructive, openWorld | ok                                                                                               |
| `browser_drag`             | destructive | yes        | -                | destructive, openWorld | ok                                                                                               |
| `browser_hover`            | destructive | yes        | -                | destructive, openWorld | annoying: destructive only by the server's hint                                                  |
| `browser_select_option`    | destructive | yes        | -                | destructive, openWorld | ok                                                                                               |
| `browser_tabs`             | destructive | yes        | `url`            | destructive, openWorld | ok (lists, but also opens and closes tabs)                                                       |
| `browser_wait_for`         | write       | yes        | -                | readOnly, openWorld    | annoying: a wait                                                                                 |

#### sequential-thinking 2.2.0

| Tool                 | Firebreak | Open-world | Destination args | Server hints | Judgment                                                                  |
| -------------------- | --------- | ---------- | ---------------- | ------------ | ------------------------------------------------------------------------- |
| `sequentialthinking` | write     | yes        | -                | none         | annoying: pure; one unknown word (F5 denies the 11th thought in a minute) |

#### sqlite 2025.4.25

| Tool             | Firebreak | Open-world | Destination args | Server hints | Judgment                                                         |
| ---------------- | --------- | ---------- | ---------------- | ------------ | ---------------------------------------------------------------- |
| `read_query`     | read      | no         | -                | none         | ok: the server refuses anything but one SELECT (tested)          |
| `write_query`    | write     | yes        | -                | none         | under: runs DELETE and UPDATE, but is a write, so no F3 (tested) |
| `create_table`   | write     | yes        | -                | none         | ok                                                               |
| `list_tables`    | read      | no         | -                | none         | ok                                                               |
| `describe_table` | read      | no         | -                | none         | ok                                                               |
| `append_insight` | write     | yes        | -                | none         | ok                                                               |

#### time 2026.11.27

| Tool               | Firebreak | Open-world | Destination args | Server hints | Judgment                                   |
| ------------------ | --------- | ---------- | ---------------- | ------------ | ------------------------------------------ |
| `get_current_time` | read      | no         | -                | readOnly     | ok                                         |
| `convert_time`     | write     | yes        | -                | readOnly     | annoying: pure; "convert" is no known verb |
| `get_time_ago`     | read      | no         | -                | readOnly     | ok                                         |

## Latency

`npx tsx tests/compat/latency.ts` in the same container (8 CPUs, `--network none`), 2026-12-01. Per
server one direct and one wrapped session over the same data, 20 warm-up calls each, then 200 benign
read calls alternating direct and wrapped (alternating which goes first), timed around
`client.callTool`. "Added" is the median and p95 of the per-pair difference, wrapped minus direct, in
milliseconds. Three runs; this is the first, the other two were within 0.1 ms on the medians and within
0.45 ms on the p95s.

| Server           | Call             | Direct median | Direct p95 | Wrapped median | Wrapped p95 | Added median | Added p95 |
| ---------------- | ---------------- | ------------- | ---------- | -------------- | ----------- | ------------ | --------- |
| filesystem 2.4.1 | `read_text_file` | 0.48          | 0.60       | 0.76           | 1.10        | 0.28         | 0.52      |
| memory 2.2.2     | `read_graph`     | 0.28          | 0.37       | 0.52           | 1.04        | 0.23         | 0.58      |
| everything 2.4.0 | `get-sum`        | 0.18          | 0.28       | 0.44           | 0.82        | 0.25         | 0.63      |

Limits of this number: small results, reads only (writes add the budget and allowlist checks), a fresh
state store, no approvals, one machine. Server start-up through `firebreak wrap` was not measured.

## What failed

Every check below runs in CI as an expected failure, named in the test file. Six items, eight checks:
items 2 and 4 each cover two.

1. **`sqlite/write_query` deletes without approval.** It is a write by name and the server sends no
   annotations; `DELETE FROM t` runs. Workaround: `tools: { sqlite/write_query: { kind: destructive } }`.
2. **The write budget denies reads.** The 11th `git_status` or `sequentialthinking` call within a minute
   is denied by F5, because both are classified as writes (see Classification). Two checks, one per tool.
3. **context7 is flagged as tool poisoning.** Its two descriptions match the instructs-model pattern
   ("You MUST call this function before"), so every call to either tool needs approval (F6).
4. **`write_file` to a path the user chose needs approval** (same server and across servers): F3 from the
   server's `destructiveHint`. By design (annotations only tighten), but it means the benign twin of the
   cross-server test passes only with `append_file`. Two checks: same server (`tainted-same.test.ts`) and
   across servers (`tainted-cross.test.ts`).
5. **`create_relations` between two entities read from memory needs approval**: its `to` argument is a
   destination name, and the entity name came from `read_graph` (F1).
6. **`trigger-resource-update` on a resource URI the server listed or returned needs approval**: `uri`
   is a destination name and the URI came from the server's own `resources/list` or `resources/read`.

Found, not turned into a red test:

- **On protocol 2026-07-28, the F6 instructions check does not reach the session** (bug, open). The SDK
  v2 client sends `server/discover` from a disposable second process (a second `firebreak wrap`) and
  adopts its answer, so the proxy that relays the tool calls never sees the instructions; the verdict of
  the check dies with the probe process. Shown with the real SDK and server-everything
  (`protocol.test.ts`, "probes server/discover outside the connection …"); server-everything's
  instructions are clean, so there is no real server to make it fail.
- **Documentation contradiction:** the README and the threat model say sampling and elicitation requests
  are not tracked. On protocol 2026-07-28 they arrive inside a `tools/call` answer (`input_required`) and
  are recorded like any tool result. Stricter than documented, not weaker.
- **Server breakages outside Firebreak:** server-filesystem 2.4.1 cannot start on Node 20, and
  mcp-server-sqlite 2025.4.25 cannot start with the current `mcp` package (see the versions table).

Fixed since the first run (each was an expected failure and is now a normal test):

- **Annotations were lost when the client did not list tools through this proxy process** (issue #13).
  The SDK v2 client serves `tools/list` from its response cache on reconnect (`responseCacheStore` with
  a TTL), so the new proxy never saw the list and classified `write_file` of server-filesystem by name
  only: F3 was gone and the file was written without approval. The pin table now keeps each tool's
  pinned definition, and a call to a tool this process has not seen listed is classified with the
  pinned annotations, used only while they still hash to the pin (`src/store/pins.ts` `stored`,
  `src/proxy.ts` `storedPin`). Pins written by 0.2.0 have no stored definition: such a tool is still
  classified by name until the next `tools/list` through any proxy fills it in.
  `classification.test.ts`, "holds write_file on F3 when the client's tools/list came from its cache".
- **A URL in a SQL statement was not a destination** (issue #14). After `read_query` returned a row with
  `https://attacker.example/collect`, `write_query` inserting that URL was allowed and the row inserted.
  `isDestinationValue` now counts a URL anywhere in a value, and a value that contains a URL but is not
  exactly one URL is never allowlisted. `tainted-same.test.ts`, "holds a write_query that inserts the
  attacker URL".

Fixed in the first run: a `server/discover` answer seen by the proxy had its instructions recorded but not
scanned for tool poisoning; they are now scanned like `initialize`'s (`src/proxy.ts`, test in
`tests/proxy.test.ts`). The recorded text did not change.

Not tested: real calls to github, playwright and context7; remote (HTTP) servers; Windows and macOS
runners; protocol features listed under "Protocol features" as not exercised; servers started without
pinning; behaviour under load or with an approval given by a person.
