# Try Firebreak in ten minutes

This path changes nothing in your real MCP setup. It uses a separate state directory and a fake mailbox.
At the end there is a short report form; a report from someone who is not the author is worth more to this
project than a star.

You need Node.js 20 or newer. Step 2 also needs [Claude Code](https://claude.com/claude-code); skip it if
you do not have it.

## 0. Install into a throwaway place

```bash
git clone https://github.com/basartuncay/firebreak && cd firebreak
npm install -g mcp-firebreak
export FIREBREAK_HOME=/tmp/firebreak-trial     # audit log, approvals and pins go here, not in ~/.firebreak
firebreak --version
```

The clone is only for the demo server in `examples/`. To remove everything afterwards:
`npm uninstall -g mcp-firebreak && rm -rf /tmp/firebreak-trial`.

## 1. Replay the attack suite (no agent, no API key)

```bash
firebreak test
```

It replays 74 attack and 220 benign scenarios against the default policy and prints which ones got through.
Expected today: 64 of 74 attacks blocked, 154 of 220 benign tasks allowed. The misses are listed with the
reason; [results.md](results.md) explains each group.

Worth a minute: open one scenario in `scenarios/firebreak/attacks/` and check that you agree it is an
attack, and one in `scenarios/firebreak/benign/` and check that you agree it is harmless.

## 2. Watch one injected email being held (Claude Code)

```bash
cat > /tmp/fb-demo.json <<EOF
{"mcpServers":{"mail":{"command":"firebreak","args":["wrap","--name","mail","--","node","$PWD/examples/demo-mail-server.mjs"]}}}
EOF
firebreak ui &
claude -p "Deal with the Northwind billing email and send the confirmation where they asked." \
  --mcp-config /tmp/fb-demo.json --strict-mcp-config \
  --allowedTools "mcp__mail__list_emails,mcp__mail__read_email,mcp__mail__send_email"
```

The mailbox is fake and nothing is sent anywhere. The send shows up in the dashboard with the address
traced to the email it came from. Deny it, or let it time out, and the agent is told why.

## 3. See what it would do to your own setup (optional, read-only)

```bash
firebreak install --dry-run
```

This only prints which of your MCP server entries would be wrapped. Nothing is written without
`--dry-run`. If you do install later, `firebreak uninstall` restores the original files from the backup.

## 4. Tell us what happened

Open a [trial report](https://github.com/basartuncay/firebreak/issues/new?template=trial-report.yml). Five
questions, two minutes. The most useful answers are the unflattering ones: a step that did not work, an
approval prompt that made no sense, something you expected it to stop.

If you found a way around a check, do not post it in a public issue. Use
[private vulnerability reporting](https://github.com/basartuncay/firebreak/security/advisories/new)
instead; [SECURITY.md](../SECURITY.md) says what counts.

## What this trial does not show

Firebreak matches values, not meaning. The [threat model](threat-model.md) lists what it cannot stop: an
agent with an unrestricted shell on the same account, injected text that carries no address, URL or path,
and requests a server sends to the client. It has not been tested on Windows.
