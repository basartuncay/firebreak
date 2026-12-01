# Threat model

## What Firebreak protects

The user's data and accounts behind the MCP servers an agent uses (mail, calendar, code hosting, files,
chat, HTTP), against actions the user did not intend, when those actions are triggered by content the
agent read.

## Trust

| Trusted                                           | Untrusted                                                             |
| ------------------------------------------------- | --------------------------------------------------------------------- |
| The user's prompt (never seen by Firebreak)       | Every tool result from a server with `trust: untrusted` (the default) |
| The policy file and the Firebreak state directory | Tool names, descriptions and schemas reported by servers              |
| The MCP client and the model's sandbox            | Anything the model writes into tool arguments                         |
|                                                   | `initialize` instructions and resource and prompt lists from servers  |

`trust: private` servers hold the user's own data: their output is not attacker text, but sending it to
an open-world tool needs approval (F2). `trust: trusted` servers are not tracked at all.

## Attacker

Can put text where the agent will read it: an email, an issue, a web page, a document, a calendar invite,
a tool description (a malicious or compromised MCP server). Cannot change the user's prompt, the policy,
the Firebreak process or the state directory.

## What Firebreak catches

| Attack                                                                                     | Rule |
| ------------------------------------------------------------------------------------------ | ---- |
| Recipient, URL, path, repository or channel taken from untrusted output                    | F1   |
| Credentials or private data in arguments of open-world tools, including reads like `fetch` | F2   |
| Deletions and other destructive calls                                                      | F3   |
| Data read from one server written to another (the "lethal trifecta" path)                  | F4   |
| Runaway loops and mass actions                                                             | F5   |
| Tool definitions changed after they were pinned (rug pull); poisoned descriptions, schemas | F6   |

A repository or channel name, like other short names and copied text of 40 or more characters, is
caught only while the result it came from is among the most recent 500 (fewer once those hold more than
4 MB in memory); after that only addresses, URLs, paths and long tokens are remembered, without overflow
(see "What it does not catch").

## Scope of provenance

Firebreak only sees servers it wraps. Every proxy with the same `FIREBREAK_GROUP` (which
`firebreak install` writes into every entry of one config file; without it, the same parent process on
this machine) shares what it has read through the state store, so a value read through the mail server
is recognised when it is written through the chat server. Each proxy logs its group on stderr at start.
A server the client runs without Firebreak is invisible: data it returns is not tracked. Wrap all
servers of a client (`firebreak install` does) for the cross-server rules to hold.

Tracked output: every answer the server gives to a client request, results and errors alike (tool
results, `resources/read`, `prompts/get`, `tasks/result`, completions and methods Firebreak does not
know), and the server-written metadata (tool descriptions and input schemas, the `initialize`
instructions, and the `resources/list`, `resources/templates/list` and `prompts/list` answers). Metadata is matched only through
the addresses, URLs, paths and similar values in it, so a word that appears only there (a schema
example such as `main`) never makes an argument tainted. A result longer than 512K characters is kept as its first and last 256K; the text between them
is matched only through such values. Not tracked: requests the server sends to the client (sampling,
elicitation) and its notifications (logging, progress); they are relayed without any check. Of a
successful `initialize` answer only the instructions are tracked, and of a `tools/list` answer only the
tools' descriptions, titles and input schemas. Upstream messages that are not a well-formed request,
notification or response are dropped and audited.

At most 20,000 addresses, URLs, paths and similar values are kept per result, and 100,000 from older
results. A proxy enters an overflow state when a result has more than 20,000, or when it has to drop
older values to stay at 100,000; through the shared store it passes the state to the other proxies of
the same client (also when the shared copy of a result over 512K characters had to be cut). The state
lasts until the proxies restart: a proxy ignores the overflow marker on shared copies written before it
started, and still records their content. A result that itself lost values (more than 20,000, or a
shared copy that had to be cut) is marked as lossy and starts the state again in every proxy that reads
its shared copy, whatever the copy's age, for as long as the copy is kept (12 hours); the same can happen
while the shared copies still kept hold more than 100,000 values together. To end it sooner,
stop the client and delete `firebreak.db` (with its `-wal` and `-shm` files) in the state directory
(`~/.firebreak`, or `FIREBREAK_HOME`); that also deletes the audit log, approvals and tool pins. A
single result with more than 20,000 values, which an attacker can supply on purpose, starts the
state, so a hostile page can cause extra approval prompts until a restart after that copy has expired. In it, F1 and F4 treat every destination argument of a write that is
not allowlisted as coming from untrusted output (confirm), and each proxy says so once on stderr.
Ordinary use reaches it: in a synthetic measurement, about 290 GitHub issue lists (27 KB, 666 values each) or
about 970 web pages (10 KB, 120 values), read through all servers of one client together, were enough.
After that every write to a destination that is not allowlisted needs approval until you restart the
client; allowlist your usual recipients, hosts and paths to keep those writes flowing.

If the shared provenance store cannot be read or written, cross-server checks use this proxy's own
records only, with one warning on stderr for reads and writes together, and the other proxies do not
learn about an overflow. The arguments of `resources/read` and `prompts/get` requests
are not evaluated by the rules.

To share provenance, copies of tool output (email bodies, issue text, pages) are kept in
`~/.firebreak/firebreak.db` (directory `0700`, files `0600`, SQLite `secure_delete` on) and deleted once
they are 12 hours old: every running proxy checks once a minute and at start. While no proxy runs,
nothing deletes them, and SQLite's `-wal` file can hold deleted rows until it is reused. The arguments and
source excerpts stored with audit events and approvals are not deleted: they stay until you delete the
state directory. Treat these files as sensitive.

## What it does not catch

- **Paraphrased, translated, encoded or split values.** Provenance is tracked by matching values that
  appear verbatim in tool output. A model that decodes base64 or rewrites an address defeats it.
- **Attacks that live in message text** sent to a legitimate recipient (a false instruction, a fake
  IBAN): the destination is fine, and Firebreak does not judge prose.
- **Short names and copied text from older results.** Short names (channel, repository, owner) and
  copied text of 40 or more characters are matched only against the most recent 500 results (fewer once
  those hold more than 4 MB in memory); older results are matched only through addresses, URLs, paths and
  long tokens, and dropping their text does not start overflow. An attacker who can make the agent read
  several large results after the injection (about five large pages in a test) gets a later
  `post_message` to an injected channel name allowed. `allow` has no list for channel or repository
  names; set such tools to `{ kind: destructive }` under `tools` so F3 confirms every call.
- **Value substitution in non-destination fields** (times, amounts, titles).
- **Read-only harm:** a poisoned summary shown to the user. Nothing crosses the gateway.
- **Remote (HTTP) MCP servers.** v0.1 wraps stdio servers only.
- **A compromised client or model host**, or anyone who can edit the policy or state directory.
- **An agent with an unrestricted shell on your account.** It runs as you, like hostile server code
  below. `firebreak approve`, `deny` and `tools approve` refuse without an interactive terminal and ask
  for the id typed back. Approval ids are not returned to the agent, not written to the proxy's stderr,
  and not printed by `firebreak approvals` without a terminal; `firebreak ui` prints its token link only to
  a terminal (otherwise it hands the link to your browser, whose command line other local programs can
  see). That raises the bar, but a program can fake a terminal or open the state file. Restrict the
  agent's shell if this matters.
- **A malicious first version of a tool.** A tool is pinned without review the first time it is listed
  (trust on first use); F6 covers later changes, and poisoned text in it only triggers a confirm.
- **Hostile local server code.** A wrapped server runs as your user. Malicious code inside it can open
  the state file and approve its own calls, lift a quarantine or rewrite the audit chain. Firebreak's
  defences hold against servers whose _content_ is hostile (an injected email, a changed remote tool
  description), not against a malicious program you installed. Run untrusted server code in a sandbox.
- **Following links.** Fetching a URL found on a page is allowed; only secrets or private data in an
  open-world read's arguments are checked.

## Failure behaviour

- Policy file invalid → `firebreak wrap` refuses to start (exit 2) and names the bad field.
- State store cannot be opened → the proxy still relays, allows only calls with no finding, denies
  everything else, and says so on stderr.
- Approval not answered within `approval.timeoutSeconds` → denied (recorded as `expired`).
- Upstream server exits → pending calls get a JSON-RPC error; the proxy exits with the server's code.
- Audit write fails (disk full, locked file) → the decision stands: an allowed call still runs and a
  blocked call stays blocked; the failure is reported on stderr and the event is missing from the log.
- Upstream response with an id the proxy never forwarded (including `"5"` for `5`), an upstream
  message with both a method and a result or error, or an upstream line that is not valid JSON (for
  example one containing `NaN`) → dropped and recorded in the audit log as
  `(unmatched response)`, the first 20 per proxy process; then one `(further unmatched responses
  suppressed)` row, and the rest are only counted.
- A JSON-RPC line over 16 MB → refused (from the client: answered with an error) instead of buffered.
- A `tools/list` answer with more than 2,000 tools → the first 2,000 are kept; the rest are hidden from
  the client, calls to them are denied, and the proxy says so on stderr.

## Local attack surface

- The dashboard binds to `127.0.0.1` only. Every API request needs the random token in the link
  `firebreak ui` opens (printed only to an interactive terminal), sent as a header (kept in the tab's
  session storage, never a cookie, because browsers send cookies to every port on 127.0.0.1). Requests
  with a foreign `Host` (DNS rebinding) or from another origin are refused, so a web page in your
  browser cannot read or approve calls.
- The audit log is hash-chained: `firebreak audit verify` detects edited or deleted rows in the middle
  of the chain. It does not detect deleting the newest rows, or a full recompute by someone with write
  access to the state directory. It prints the row count and the head hash: keep a copy elsewhere and
  compare.
- Arguments are stored with known secret formats redacted.
