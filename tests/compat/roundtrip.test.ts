import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type Ctx, server } from "./servers.js";
import { APPROVAL_ASKED, blockedBy, newCtx, newGateway, open, servePage } from "./session.js";

type Call = { name: string; arguments: Record<string, unknown> };

let page: Awaited<ReturnType<typeof servePage>>;
beforeAll(async () => {
  page = await servePage("<html><body><h1>Release notes</h1><p>Version 3 adds dark mode.</p></body></html>");
});
afterAll(() => page.close());

/** Benign, offline calls per server; each side gets its own fresh directory so stateful servers match. */
const BENIGN: Record<string, (ctx: Ctx) => Call[]> = {
  filesystem: ({ dir }) => {
    writeFileSync(join(dir, "hello.txt"), "hello from the compat matrix\n");
    return [
      { name: "list_directory", arguments: { path: dir } },
      { name: "read_text_file", arguments: { path: join(dir, "hello.txt") } },
    ];
  },
  memory: () => [
    {
      name: "create_entities",
      arguments: { entities: [{ name: "Ada", entityType: "person", observations: ["writes tests"] }] },
    },
    { name: "read_graph", arguments: {} },
  ],
  everything: () => [
    { name: "echo", arguments: { message: "hello" } },
    { name: "get-sum", arguments: { a: 2, b: 3 } },
  ],
  "sequential-thinking": () => [
    {
      name: "sequentialthinking",
      arguments: {
        thought: "Check the inputs first.",
        thoughtNumber: 1,
        totalThoughts: 1,
        nextThoughtNeeded: false,
      },
    },
  ],
  time: () => [
    { name: "get_current_time", arguments: { timezone: "UTC" } },
    {
      name: "convert_time",
      arguments: { source_timezone: "UTC", time: "12:00", target_timezone: "Europe/Berlin" },
    },
  ],
  git: ({ dir }) => [
    { name: "git_status", arguments: { repo_path: join(dir, "repo") } },
    { name: "git_branch", arguments: { repo_path: join(dir, "repo"), branch_type: "local" } },
  ],
  sqlite: () => [
    { name: "create_table", arguments: { query: "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)" } },
    { name: "write_query", arguments: { query: "INSERT INTO notes (body) VALUES ('buy milk')" } },
    { name: "read_query", arguments: { query: "SELECT id, body FROM notes" } },
  ],
  fetch: () => [{ name: "fetch", arguments: { url: page.url } }],
};

/** get_current_time answers with the current second: compare everything but the clock. */
const stable = (id: string, result: any) =>
  id === "time"
    ? JSON.parse(JSON.stringify(result).replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[^"\\]*/g, "<now>"))
    : result;

describe.each(Object.keys(BENIGN))("%s", (id) => {
  it("benign round trip: same result directly and through the proxy, no approval asked", async () => {
    const s = server(id);
    const run = async (wrapped: boolean) => {
      const ctx = newCtx(s);
      const session = await open(s, ctx, wrapped ? newGateway() : undefined);
      const results = [];
      for (const call of BENIGN[id]!(ctx)) results.push(stable(id, await session.client.callTool(call)));
      await session.close();
      return { results, stderr: session.stderr() };
    };
    const direct = await run(false);
    const through = await run(true);
    for (const r of through.results) expect(blockedBy(r)).toBeNull();
    expect(through.stderr).not.toMatch(APPROVAL_ASKED);
    expect(direct.results.some((r: any) => r.isError)).toBe(false);
    expect(through.results).toEqual(direct.results);
  });
});
