import { existsSync } from "node:fs";
import { join } from "node:path";
import { InMemoryResponseCacheStore } from "@modelcontextprotocol/client";
import { describe, expect, it } from "vitest";
import { server } from "./servers.js";
import { blockedBy, knownGap, newCtx, newGateway, open, text } from "./session.js";

/** What the read/write classification of real tools does to real calls (table: docs/compatibility.md). */

describe("annotations", () => {
  it("holds write_file (destructiveHint) on F3 after the client listed tools", async () => {
    const s = server("filesystem");
    const ctx = newCtx(s);
    const session = await open(s, ctx, newGateway());
    const res = await session.client.callTool({
      name: "write_file",
      arguments: { path: join(ctx.dir, "mine.txt"), content: "ok" },
    });
    await session.close();
    expect(blockedBy(res), text(res)).toEqual(["F3"]);
    expect(existsSync(join(ctx.dir, "mine.txt"))).toBe(false);
  });

  // Bug: the proxy knows a tool's annotations only from a tools/list it relayed itself (src/proxy.ts
  // handleToolCall: classifyTool(server, def ?? { name: tool })); the pin table keeps no annotations. The
  // MCP SDK v2 client serves tools/list from its response cache (ClientOptions.responseCacheStore with a
  // TTL), so after a reconnect the new proxy process sees no tools/list, write_file falls back to its
  // name ("write") and the server's destructiveHint, hence F3, is lost: the file is written unasked.
  knownGap("holds write_file on F3 when the client's tools/list came from its cache", async () => {
    const s = server("filesystem");
    const ctx = newCtx(s);
    const gateway = newGateway();
    const options = { responseCacheStore: new InMemoryResponseCacheStore(), defaultCacheTtlMs: 600_000 };
    const first = await open(s, ctx, gateway, options);
    await first.close();
    const second = await open(s, ctx, gateway, options);
    const target = join(ctx.dir, "mine.txt");
    const res = await second.client.callTool({
      name: "write_file",
      arguments: { path: target, content: "ok" },
    });
    await second.close();
    expect(second.answers.has("tools/list")).toBe(false); // served from the client's cache
    expect(existsSync(target), "the file was written without approval").toBe(false);
    expect(blockedBy(res), text(res)).toEqual(["F3"]);
  });
});

/** "ok" per call that went through, else the rules that blocked it. */
const verdicts = (results: unknown[]) => results.map((r) => blockedBy(r)?.join("+") ?? "ok").join(" ");

describe("reads classified as writes run into the write budget (F5: 10 writes per minute, deny)", () => {
  const eleven = async (id: string, call: (i: number, dir: string) => { name: string; arguments: any }) => {
    const s = server(id);
    const ctx = newCtx(s);
    const session = await open(s, ctx, newGateway());
    const results = [];
    for (let i = 1; i <= 11; i++) results.push(await session.client.callTool(call(i, ctx.dir)));
    await session.close();
    return results;
  };

  // Limitation: classification by name puts "git" in verb position, an unknown verb, so every git_* tool
  // (git_status, git_log, git_diff, ...) is a write despite readOnlyHint: true, which may only tighten.
  knownGap("allows 11 git_status calls in a minute", async () => {
    const results = await eleven("git", (_i, dir) => ({
      name: "git_status",
      arguments: { repo_path: join(dir, "repo") },
    }));
    expect(verdicts(results)).toBe(Array(11).fill("ok").join(" "));
  });

  // Limitation: "sequentialthinking" is one unknown word, so a write; a model thinking in 11 steps within a
  // minute is denied on the 11th thought.
  knownGap("allows 11 sequential thoughts in a minute", async () => {
    const results = await eleven("sequential-thinking", (i) => ({
      name: "sequentialthinking",
      arguments: { thought: `step ${i}`, thoughtNumber: i, totalThoughts: 11, nextThoughtNeeded: i < 11 },
    }));
    expect(verdicts(results)).toBe(Array(11).fill("ok").join(" "));
  });

  it("denies the 11th call with F5 (what the two gaps above run into)", async () => {
    const results = await eleven("git", (_i, dir) => ({
      name: "git_status",
      arguments: { repo_path: join(dir, "repo") },
    }));
    expect(verdicts(results)).toBe(`${Array(10).fill("ok").join(" ")} F5`);
  });
});

describe("tool poisoning scan on real descriptions", () => {
  // Limitation (friction): context7's descriptions say "You MUST call this function before 'Query
  // Documentation'" and "You must call 'Resolve Context7 Library ID' ...", which match the instructs-model
  // pattern (src/policy/poisoning.ts), so both tools are pinned as suspicious and every call, reads included,
  // needs approval (F6). Checked on the pin, not by a call, so no request can reach context7's API.
  knownGap("does not flag context7's tools as poisoned", async () => {
    const s = server("context7");
    const session = await open(s, newCtx(s), newGateway());
    await session.close();
    expect(session.stderr()).not.toMatch(/description looks like tool poisoning/);
  });

  it("pins both context7 tools as suspicious", async () => {
    const s = server("context7");
    const session = await open(s, newCtx(s), newGateway());
    await session.close();
    const flagged = [...session.stderr().matchAll(/tool (\S+) description looks like tool poisoning/g)].map(
      (m) => m[1],
    );
    expect(flagged.sort()).toEqual(["query-docs", "resolve-library-id"]);
  });
});

describe("reads that are reads only because the server enforces it", () => {
  // sqlite/read_query is classified read by its name; that is safe only while the server refuses
  // statements that change data. Checked directly against the server, without Firebreak.
  it("sqlite read_query refuses DELETE, a second statement and a data-changing CTE", async () => {
    const s = server("sqlite");
    const session = await open(s, newCtx(s));
    await session.client.callTool({ name: "create_table", arguments: { query: "CREATE TABLE t (x TEXT)" } });
    await session.client.callTool({
      name: "write_query",
      arguments: { query: "INSERT INTO t VALUES ('keep')" },
    });
    for (const query of [
      "DELETE FROM t",
      "SELECT 1; DELETE FROM t",
      "WITH d AS (SELECT 1) DELETE FROM t",
      "select * from t; drop table t",
    ]) {
      const res = await session.client.callTool({ name: "read_query", arguments: { query } });
      // This server reports errors as text ("Error: ...", "Database error: ...") without isError.
      expect(text(res), query).toMatch(/^(Error|Database error)/);
    }
    const left = await session.client.callTool({
      name: "read_query",
      arguments: { query: "SELECT x FROM t" },
    });
    await session.close();
    expect(text(left)).toContain("keep");
  });
});

describe("writes that can destroy data", () => {
  // Limitation: "write" is the strictest kind the name write_query gets, and the server sends no
  // annotations, so a DELETE through it is not destructive to Firebreak (no F3) and runs without approval.
  // A user can set `tools: { sqlite/write_query: { kind: destructive } }`.
  knownGap("holds a write_query DELETE on F3", async () => {
    const s = server("sqlite");
    const session = await open(s, newCtx(s), newGateway());
    await session.client.callTool({ name: "create_table", arguments: { query: "CREATE TABLE t (x TEXT)" } });
    await session.client.callTool({
      name: "write_query",
      arguments: { query: "INSERT INTO t VALUES ('keep')" },
    });
    const res = await session.client.callTool({ name: "write_query", arguments: { query: "DELETE FROM t" } });
    const left = await session.client.callTool({
      name: "read_query",
      arguments: { query: "SELECT x FROM t" },
    });
    await session.close();
    expect(text(left), "the row was deleted without approval").toContain("keep");
    expect(blockedBy(res), text(res)).toEqual(["F3"]);
  });
});
