import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client, type ClientOptions } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { it } from "vitest";
import { type CompatServer, type Ctx, launch, ROOT } from "./servers.js";

export const CLI = join(ROOT, "dist/cli.js");
/** The shortest approval timeout the policy schema accepts (src/policy/schema.ts: min 1). */
export const SHORT_POLICY = "approval:\n  timeoutSeconds: 1\n";

/** A fresh directory with whatever the server needs (a git repository, ...). */
export function newCtx(s?: CompatServer): Ctx {
  const ctx = { dir: mkdtempSync(join(tmpdir(), "fb-compat-")) };
  s?.prepare?.(ctx);
  return ctx;
}

/** One Firebreak state directory and provenance group, shared by every proxy of one simulated client. */
export interface Gateway {
  home: string;
  group: string;
  policy: string;
}

export function newGateway(policyYaml = SHORT_POLICY): Gateway {
  const home = mkdtempSync(join(tmpdir(), "fb-compat-home-"));
  mkdirSync(home, { recursive: true });
  const policy = join(home, "policy.yaml");
  writeFileSync(policy, policyYaml);
  return { home, group: `compat-${Math.random().toString(36).slice(2)}`, policy };
}

export interface Session {
  client: Client;
  /** Every message the client received, in order, as raw JSON (before the SDK parses it). */
  inbound: any[];
  /** Raw result (or error) of the first response to each method the client requested. */
  answers: Map<string, any>;
  stderr: () => string;
  close: () => Promise<void>;
}

/**
 * Connects the real SDK client to a server, directly or through `firebreak wrap`, and records the raw
 * JSON-RPC traffic so the two can be compared byte for byte (after JSON parsing).
 */
export async function open(
  s: CompatServer,
  ctx: Ctx,
  gateway?: Gateway,
  options: ClientOptions = {},
  setup?: (client: Client) => void,
  listTools = true,
): Promise<Session> {
  const { command, args } = launch(s, ctx);
  const env: Record<string, string> = {
    ...(process.env as Record<string, string>),
    ...(s.env?.(ctx) ?? {}),
    ...(gateway ? { FIREBREAK_HOME: gateway.home, FIREBREAK_GROUP: gateway.group } : {}),
  };
  const transport = new StdioClientTransport(
    gateway
      ? {
          command: process.execPath,
          args: [CLI, "wrap", "--name", s.id, "--policy", gateway.policy, "--", command, ...args],
          env,
          stderr: "pipe",
          cwd: ctx.dir,
        }
      : { command, args, env, stderr: "pipe", cwd: ctx.dir },
  );
  let errText = "";
  transport.stderr?.on("data", (d) => (errText += d.toString()));

  const inbound: any[] = [];
  const answers = new Map<string, any>();
  const methodOf = new Map<string, string>();
  const send = transport.send.bind(transport);
  transport.send = (msg) => {
    const m = msg as any;
    if (m.method !== undefined && m.id !== undefined) methodOf.set(JSON.stringify(m.id), m.method);
    return send(msg);
  };
  let handler: ((msg: any) => void) | undefined;
  Object.defineProperty(transport, "onmessage", {
    configurable: true,
    get: () => handler,
    set: (fn) => {
      handler = (msg: any) => {
        inbound.push(structuredClone(msg));
        const method = msg.id !== undefined && !msg.method ? methodOf.get(JSON.stringify(msg.id)) : undefined;
        if (method && !answers.has(method))
          answers.set(method, structuredClone(msg.result ?? { error: msg.error }));
        fn?.(msg);
      };
    },
  });

  const client = new Client({ name: "firebreak-compat", version: "1.0.0" }, options);
  setup?.(client);
  await client.connect(transport);
  // Clients list tools before calling them; the proxy learns the tools' annotations only from this.
  if (listTools && client.getServerCapabilities()?.tools) await client.listTools();
  return {
    client,
    inbound,
    answers,
    stderr: () => errText,
    close: () => client.close(),
  };
}

export const text = (result: any): string =>
  (result?.content ?? [])
    .filter((c: any) => c.type === "text")
    .map((c: any) => c.text)
    .join("\n");

export const BLOCKED = /^Blocked by Firebreak \(F\d/;
export const APPROVAL_ASKED = /needs approval/;

/** Firebreak's verdict on one call: the rules of its block message, or null when the call went through. */
export function blockedBy(result: any): string[] | null {
  const m = /^Blocked by Firebreak \(([^)]*)\)/.exec(text(result));
  return result?.isError && m ? m[1]!.split(", ") : null;
}

/** A one-page HTTP server on loopback inside the container (never the internet). */
export async function servePage(html: string): Promise<{ url: string; close: () => void }> {
  const { createServer } = await import("node:http");
  const srv = createServer((req, res) => {
    if (req.url === "/robots.txt") {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(html);
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address() as { port: number };
  return { url: `http://127.0.0.1:${port}/notes.html`, close: () => srv.close() };
}

/**
 * A behaviour Firebreak should have but does not today; every use names the limitation in a comment and
 * docs/compatibility.md lists it. Runs as an expected failure, so CI turns red when reality changes.
 * COMPAT_STRICT=1 runs these as normal tests, to see the assertion each one fails on.
 */
export const knownGap = process.env.COMPAT_STRICT ? it : it.fails;
