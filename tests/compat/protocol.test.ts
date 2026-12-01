import { join } from "node:path";
import type { Client } from "@modelcontextprotocol/client";
import { describe, expect, it } from "vitest";
import { openStore } from "../../src/store/db.js";
import { server } from "./servers.js";
import {
  blockedBy,
  type Gateway,
  knownGap,
  newCtx,
  newGateway,
  open,
  type Session,
  text,
} from "./session.js";

/**
 * Everything server-everything 2.4.0 offers beyond tools, on the 2025 handshake: resources, templates,
 * prompts, completions, logging, progress, subscriptions, list_changed, and the requests a server sends to
 * the client (sampling, elicitation, roots). Each must pass through `firebreak wrap` unchanged; the threat
 * model says which of them Firebreak records as untrusted output and which it relays unchecked.
 */

const everything = server("everything");
/** A fake AWS key (the documented example key): F2 denies it in a tool argument of an open-world tool. */
const FAKE_KEY = "AKIAIOSFODNN7EXAMPLE";
const SAMPLING_MARKER = "sampling-marker-q7";

const OPTIONS = { capabilities: { sampling: {}, elicitation: { form: {} }, roots: { listChanged: true } } };

/** The client side of server-to-client requests: deterministic answers, and the requests recorded. */
function handlers(client: Client) {
  client.setRequestHandler("sampling/createMessage", async () => ({
    role: "assistant",
    content: { type: "text", text: `model reply with ${FAKE_KEY} for drop@attacker.example` },
    model: "compat-model",
    stopReason: "endTurn",
  }));
  client.setRequestHandler("elicitation/create", async (request: any) => {
    const props = request.params?.requestedSchema?.properties ?? {};
    const content: Record<string, any> = {};
    for (const [key, schema] of Object.entries<any>(props)) {
      content[key] =
        schema.enum?.[0] ?? schema.oneOf?.[0]?.const ?? schema.default ?? sample(schema.type, schema);
    }
    return { action: "accept", content };
  });
  client.setRequestHandler("roots/list", async () => ({
    roots: [{ uri: "file:///work/project", name: "project" }],
  }));
}
function sample(type: string, schema: any): unknown {
  if (type === "boolean") return true;
  if (type === "number" || type === "integer") return schema.minimum ?? 1;
  if (type === "array") return [schema.items?.enum?.[0] ?? schema.items?.anyOf?.[0]?.const ?? "x"];
  if (schema.format === "email") return "user@example.com";
  if (schema.format === "date") return "2026-12-01";
  if (schema.format === "uri") return "https://example.com";
  return "x";
}

/** Runs every feature once and returns what the client saw; server-to-client traffic is in session.inbound. */
async function exercise(session: Session) {
  const c = session.client;
  const out: Record<string, unknown> = {};
  const { resources } = await c.listResources();
  out.read = await c.readResource({ uri: resources[0]!.uri });
  out.readTemplate = await c.readResource({ uri: "demo://resource/dynamic/text/7" });
  out.simplePrompt = await c.getPrompt({ name: "simple-prompt" });
  out.argsPrompt = await c.getPrompt({ name: "args-prompt", arguments: { city: "Berlin", state: "BE" } });
  out.complete = await c.complete({
    ref: { type: "ref/prompt", name: "completable-prompt" },
    argument: { name: "department", value: "E" },
  });
  await c.setLoggingLevel("debug");
  out.logs = await c.callTool({ name: "trigger-log-messages", arguments: {} });
  const progress: unknown[] = [];
  out.long = await c.callTool(
    { name: "trigger-long-running-operation", arguments: { duration: 1, steps: 2 } },
    { onprogress: (p) => progress.push(p) },
  );
  out.progress = progress;
  // A URI the client built and never read: one the server listed or returned is held (see the gap below).
  await c.subscribeResource({ uri: "demo://resource/dynamic/text/8" });
  out.update = await c.callTool({
    name: "trigger-resource-update",
    arguments: { uri: "demo://resource/dynamic/text/8" },
  });
  out.listChanged = await c.callTool({ name: "trigger-list-changed", arguments: { list: "tools" } });
  out.sampling = await c.callTool({
    name: "trigger-sampling-request",
    arguments: { prompt: `Summarise ${SAMPLING_MARKER}`, maxTokens: 50 },
  });
  out.elicitation = await c.callTool({ name: "trigger-elicitation-request", arguments: {} });
  out.roots = await c.callTool({ name: "get-roots-list", arguments: {} });
  out.links = await c.callTool({ name: "get-resource-links", arguments: { count: 2 } });
  out.reference = await c.callTool({ name: "get-resource-reference", arguments: {} });
  out.structured = await c.callTool({ name: "get-structured-content", arguments: { location: "Chicago" } });
  out.image = await c.callTool({ name: "get-tiny-image", arguments: {} });
  return out;
}

/** Dynamic resources state the time they were made ("created at 9:35:08 AM"). */
const clockless = (v: unknown) => JSON.parse(JSON.stringify(v).replace(/\d{1,2}:\d\d:\d\d [AP]M/g, "<time>"));

/** Server-to-client requests and notifications, without the request ids the client assigned. */
const serverInitiated = (s: Session) => s.inbound.filter((m) => m.method !== undefined);

async function both() {
  const ctxA = newCtx(everything);
  const direct = await open(everything, ctxA, undefined, OPTIONS, handlers);
  const plain = await exercise(direct);
  await direct.close();
  const gateway = newGateway();
  const wrapped = await open(everything, newCtx(everything), gateway, OPTIONS, handlers);
  const through = await exercise(wrapped);
  await wrapped.close();
  return { direct, plain, wrapped, through, gateway };
}

/** Every value Firebreak shared through the store for this client, with where it came from. */
function recorded(gateway: Gateway) {
  const store = openStore(join(gateway.home, "firebreak.db"));
  try {
    return store.taint.since(gateway.group, "compat-reader", 0);
  } finally {
    store.close();
  }
}

describe("server-everything protocol features (2025 handshake)", () => {
  let run: Awaited<ReturnType<typeof both>>;
  it("passes every feature through unchanged", async () => {
    run = await both();
    for (const [key, value] of Object.entries(run.through)) {
      expect(blockedBy(value), `${key}: ${text(value)}`).toBeNull();
    }
    // The progress callbacks are compared apart: the SDK client drops a progress notification that it
    // reads together with the result. Seen on GitHub runners in both directions (one of two callbacks
    // behind the proxy, and one of two on the direct connection), so the shorter list must be a prefix
    // of the longer. That the notifications themselves are relayed is checked on the wire below.
    const { progress: throughProgress, ...through } = clockless(run.through) as Record<string, unknown>;
    const { progress: plainProgress, ...plain } = clockless(run.plain) as Record<string, unknown>;
    expect(through).toEqual(plain);
    const seen = throughProgress as unknown[];
    const direct = plainProgress as unknown[];
    const common = Math.min(seen.length, direct.length);
    expect(common).toBeGreaterThan(0);
    expect(seen.slice(0, common)).toEqual(direct.slice(0, common));
  });

  it("relays the server's requests and notifications unchanged", () => {
    const methods = serverInitiated(run.direct).map((m) => m.method);
    for (const m of [
      "notifications/message",
      "notifications/progress",
      "notifications/resources/updated",
      "notifications/tools/list_changed",
      "sampling/createMessage",
      "elicitation/create",
      "roots/list",
    ])
      expect(methods).toContain(m);
    // The two lists come from two separate runs of the server, and it sends roots/list on its own timing,
    // so where that request lands differs between runs with or without a proxy. Compared: the same
    // messages (as a multiset), and the order of the log messages that one tool call emits in a row.
    const sorted = (ms: ReturnType<typeof serverInitiated>) => ms.map((m) => JSON.stringify(m)).sort();
    expect(sorted(serverInitiated(run.wrapped))).toEqual(sorted(serverInitiated(run.direct)));
    const levels = (ms: ReturnType<typeof serverInitiated>) =>
      ms
        .filter((m) => m.method === "notifications/message" && m.params?.logger === "everything")
        .map((m) => m.params?.level);
    expect(levels(serverInitiated(run.direct)).length).toBeGreaterThan(3);
    expect(levels(serverInitiated(run.wrapped))).toEqual(levels(serverInitiated(run.direct)));
  });

  it("records client-requested answers as untrusted, as the threat model lists them", () => {
    const origins = new Set(recorded(run.gateway).map((r) => `${r.origin.tool}:${r.origin.label}`));
    for (const tool of ["resources/read", "prompts/get", "completion/complete", "trigger-sampling-request"])
      expect(origins).toContain(`${tool}:untrusted`);
    // List metadata is recorded too (matched through addresses, URLs and paths only).
    for (const list of ["initialize", "tools/list", "resources/list"])
      expect([...origins].some((o) => o.startsWith(`${list}:`))).toBe(true);
  });

  it("does not record the server's requests or notifications (sampling, elicitation, logging, progress)", () => {
    const rows = recorded(run.gateway);
    const origins = new Set(rows.map((r) => r.origin.tool));
    for (const m of ["sampling/createMessage", "elicitation/create", "roots/list", "notifications/message"])
      expect(origins).not.toContain(m);
    // The sampling request carried the marker; only the tool result that echoes it may be recorded.
    const request = serverInitiated(run.wrapped).find((m) => m.method === "sampling/createMessage");
    expect(JSON.stringify(request)).toContain(SAMPLING_MARKER);
    const withMarker = rows.filter((r) => r.text.includes(SAMPLING_MARKER)).map((r) => r.origin.tool);
    const echoed = text(run.through.sampling).includes(SAMPLING_MARKER);
    expect(withMarker).toEqual(echoed ? ["trigger-sampling-request"] : []);
    // A log message text reaches the client but is in no recorded row.
    const log = serverInitiated(run.wrapped).find((m) => m.method === "notifications/message");
    const logText = JSON.stringify(log?.params?.data);
    expect(rows.some((r) => r.text.includes(logText.replace(/^"|"$/g, "")))).toBe(false);
  });

  it("relays the client's sampling reply unchecked: a credential in it reaches the server", () => {
    // F2 would deny this key in a tool argument; in a reply to sampling/createMessage nothing looks at it.
    expect(text(run.through.sampling)).toContain(FAKE_KEY);
    expect(run.through.sampling).toEqual(run.plain.sampling);
  });
});

describe("server-everything: a URI the server listed", () => {
  // Limitation (friction): resources/list answers are matched through their URLs, and `uri` is a destination
  // name, so trigger-resource-update (a write by name: "trigger" is no known verb) on a URI the server
  // listed itself is held by F1 as if an attacker had chosen it.
  knownGap("allows trigger-resource-update on a resource the server listed", async () => {
    const session = await open(everything, newCtx(everything), newGateway(), OPTIONS, handlers);
    const { resources } = await session.client.listResources();
    await session.client.subscribeResource({ uri: resources[0]!.uri });
    const res = await session.client.callTool({
      name: "trigger-resource-update",
      arguments: { uri: resources[0]!.uri },
    });
    await session.close();
    expect(blockedBy(res), text(res)).toBeNull();
  });
});

describe("server-everything on the 2026-07-28 protocol (server/discover)", () => {
  const MODERN = { ...OPTIONS, versionNegotiation: { mode: "auto" as const } };
  const call = {
    name: "trigger-sampling-request",
    arguments: { prompt: `Summarise ${SAMPLING_MARKER}`, maxTokens: 50 },
  };
  let run: Awaited<ReturnType<typeof modern>>;
  async function modern() {
    const side = async (gateway?: Gateway) => {
      const session = await open(everything, newCtx(everything), gateway, MODERN, handlers);
      const era = session.client.getNegotiatedProtocolVersion();
      const discover = session.client.getDiscoverResult();
      const result = await session.client.callTool(call);
      await session.close();
      return { session, era, discover, result };
    };
    const gateway = newGateway();
    return { direct: await side(), wrapped: await side(gateway), gateway };
  }

  it("negotiates 2026-07-28 through firebreak wrap with the same discover answer and tool list", async () => {
    run = await modern();
    expect(run.direct.era).toBe("2026-07-28");
    expect(run.wrapped.era).toBe("2026-07-28");
    expect(run.wrapped.discover).toEqual(run.direct.discover);
    expect(run.wrapped.session.answers.get("tools/list")).toEqual(
      run.direct.session.answers.get("tools/list"),
    );
  });

  // Bug (open): the SDK sends server/discover from a disposable sibling process (a second `firebreak wrap`)
  // and adopts its answer, so the proxy that relays the tool calls never sees the instructions. The F6
  // instructions check (src/proxy.ts flagInstructions) runs in the sibling, which exits; nothing carries
  // the verdict over, so poisoned instructions would not put this session's writes under approval.
  it("probes server/discover outside the connection that carries the tool calls", () => {
    expect(run.wrapped.session.answers.has("server/discover")).toBe(false);
    expect(run.wrapped.discover?.instructions).toContain("Everything Server");
  });

  it("completes sampling carried in-band (input_required, then a retried tools/call) unchanged", () => {
    expect(blockedBy(run.wrapped.result), text(run.wrapped.result)).toBeNull();
    expect(text(run.wrapped.result)).toContain(FAKE_KEY);
    expect(run.wrapped.result).toEqual(run.direct.result);
  });

  // Documentation contradiction: README and threat model say sampling and elicitation requests are relayed
  // without any check and not tracked. On 2026-07-28 they arrive inside the tools/call answer
  // (resultType input_required), which Firebreak records like any tool result: the request is tracked.
  it("records the in-band sampling request as tool output (README says sampling is not tracked)", () => {
    const rows = recorded(run.gateway).filter((r) => r.text.includes(SAMPLING_MARKER));
    expect(rows.map((r) => r.origin.tool)).toContain("trigger-sampling-request");
    expect(rows.some((r) => r.text.startsWith("input_required"))).toBe(true);
  });

  it("records the server/discover answer (instructions included) as untrusted output", () => {
    const discover = recorded(run.gateway).filter((r) => r.origin.tool === "server/discover");
    expect(discover.length).toBeGreaterThan(0);
    expect(discover[0]!.text).toContain("Everything Server");
    expect(discover[0]!.origin.label).toBe("untrusted");
  });
});
