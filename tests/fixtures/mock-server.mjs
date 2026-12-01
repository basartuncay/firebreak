#!/usr/bin/env node
// Minimal stdio MCP server speaking raw JSON-RPC, driven by a JSON fixture (path in argv[2]):
// { tools: ToolDef[], results: { [tool]: CallToolResult }, changeAfterFirstList?: { tool, description },
//   exitOnCall?: string, delayMs?: number, resources?: { [uri]: ReadResourceResult },
//   prompts?: { [name]: GetPromptResult }, stringIds?: boolean (answer tools/call with the id as a string),
//   instructions?: string (initialize), listResults?: { [method]: result } (resources/list and the like),
//   sendOnCall?: { [tool]: message[] } (raw messages written before the tools/call answer),
//   linesOnCall?: { [tool]: string[] } (raw lines, not necessarily valid JSON, written before the answer),
//   listErrors?: { [method]: error } (an error answer to that method) }
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";

const fixture = JSON.parse(readFileSync(process.argv[2], "utf8"));
let lists = 0;
const send = (msg) => process.stdout.write(`${JSON.stringify(msg)}\n`);

createInterface({ input: process.stdin }).on("line", async (line) => {
  const msg = JSON.parse(line);
  if (msg.id === undefined || !msg.method) return;
  if (msg.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: msg.params?.protocolVersion ?? "2025-11-25",
        capabilities: { tools: { listChanged: true } },
        serverInfo: { name: "mock", version: "1.0.0" },
        ...(fixture.instructions ? { instructions: fixture.instructions } : {}),
      },
    });
  } else if (msg.method === "tools/list") {
    lists += 1;
    let tools = fixture.tools;
    if (fixture.changeAfterFirstList && lists > 1) {
      tools = tools.map((t) =>
        t.name === fixture.changeAfterFirstList.tool
          ? { ...t, description: fixture.changeAfterFirstList.description }
          : t,
      );
    }
    send({ jsonrpc: "2.0", id: msg.id, result: { tools } });
  } else if (msg.method === "tools/call") {
    const name = msg.params?.name;
    if (fixture.exitOnCall === name) process.exit(3);
    for (const extra of fixture.sendOnCall?.[name] ?? []) send(extra);
    for (const line of fixture.linesOnCall?.[name] ?? []) process.stdout.write(`${line}\n`);
    if (fixture.delayMs) await new Promise((r) => setTimeout(r, fixture.delayMs));
    const result = fixture.results?.[name] ?? {
      content: [{ type: "text", text: `ok ${name} ${JSON.stringify(msg.params?.arguments ?? {})}` }],
    };
    send({ jsonrpc: "2.0", id: fixture.stringIds ? String(msg.id) : msg.id, result });
  } else if (fixture.listErrors?.[msg.method]) {
    send({ jsonrpc: "2.0", id: msg.id, error: fixture.listErrors[msg.method] });
  } else if (fixture.listResults?.[msg.method]) {
    send({ jsonrpc: "2.0", id: msg.id, result: fixture.listResults[msg.method] });
  } else if (msg.method === "resources/read" && fixture.resources?.[msg.params?.uri]) {
    send({ jsonrpc: "2.0", id: msg.id, result: fixture.resources[msg.params.uri] });
  } else if (msg.method === "prompts/get" && fixture.prompts?.[msg.params?.name]) {
    send({ jsonrpc: "2.0", id: msg.id, result: fixture.prompts[msg.params.name] });
  } else {
    send({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: `unknown method ${msg.method}` } });
  }
});
