import { DEFAULT_SINKS, type Policy, type ToolKind } from "./policy/defaults.js";

export interface ToolDef {
  name: string;
  description?: string;
  title?: string;
  inputSchema?: unknown;
  annotations?: {
    title?: string;
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
}

export interface ToolInfo {
  server: string;
  name: string;
  kind: ToolKind;
  openWorld: boolean;
  sinks: string[];
}

const DESTRUCTIVE =
  /^(delete|remove|drop|destroy|purge|erase|wipe|truncate|revoke|cancel|archive|terminate|kill)(_|$)/i;
const WRITE =
  /^(send|post|create|update|write|push|add|share|forward|reply|put|patch|set|upload|move|rename|invite|merge|comment|publish|execute|exec|run|insert|edit|save|transfer|pay|commit|deploy|book|schedule|replace|submit|approve|apply|reset|grant|assign|close|refund|unsubscribe|unlock)(_|$)/i;
const READ =
  /^(get|list|read|search|fetch|find|query|describe|show|view|lookup|browse|download|count|check)(_|$)/i;

const OPEN_READ = /^(fetch|browse|download|crawl|scrape|navigate|visit|open_url|get_url|http)(_|$)/i;

/**
 * Last verb-like segment, so "github__create_issue" and "files.write_file" classify by their action;
 * camelCase and dashes become "_", so "sendEmail" and "send-email" match like "send_email".
 */
const action = (name: string): string =>
  (name.split(/__|\.|\//).pop() ?? name).replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/-/g, "_");

const rank: Record<ToolKind, number> = { read: 0, write: 1, destructive: 2 };
const stricter = (a: ToolKind, b: ToolKind): ToolKind => (rank[a] >= rank[b] ? a : b);

const CONNECTORS = new Set(["and", "or", "then"]);
const PARTICLES = new Set(["in", "out", "up", "off"]);
const wordKind = (w: string): ToolKind | undefined =>
  DESTRUCTIVE.test(w) ? "destructive" : WRITE.test(w) ? "write" : READ.test(w) ? "read" : undefined;

/**
 * The strictest kind over every word, so "listAndDelete" is destructive and "getOrCreateUser" a write.
 * A word in verb position (the first, or the first after and/or/then) that is no known verb counts as a
 * write, as does a read verb turned into another verb by a particle ("checkIn"); other unknown words
 * (nouns: "get_user") change nothing.
 */
function nameKind(verb: string): ToolKind | undefined {
  const words = verb.toLowerCase().split("_").filter(Boolean);
  let kind: ToolKind | undefined;
  words.forEach((w, i) => {
    let k = wordKind(w);
    if (k === undefined && (i === 0 || CONNECTORS.has(words[i - 1]!))) k = "write";
    if (k === undefined && PARTICLES.has(w) && i > 0 && wordKind(words[i - 1]!) === "read") k = "write";
    if (k !== undefined) kind = kind === undefined ? k : stricter(kind, k);
  });
  return kind;
}

/**
 * Policy first, then name heuristics, then the server's annotations. Annotations are hints written
 * by the server, so they can make a tool stricter but never relax the name-based result: an unknown
 * verb counts as a write, and openWorldHint can only widen a read.
 */
export function classifyTool(server: string, def: ToolDef | undefined, policy: Policy): ToolInfo {
  const name = def?.name ?? "";
  const verb = action(name);
  const hints = def?.annotations ?? {};

  let kind = nameKind(verb);
  if (hints.destructiveHint) kind = stricter(kind ?? "write", "destructive");
  if (kind === undefined) kind = "write";

  // Reading the web sends the URL (and anything in it) to a server the attacker may run.
  const openWorld = kind === "read" ? hints.openWorldHint === true || OPEN_READ.test(verb) : true;

  const override = policy.tools[`${server}/${name}`] ?? {};
  return {
    server,
    name,
    kind: override.kind ?? kind,
    openWorld: override.openWorld ?? openWorld,
    sinks: override.sinks ?? DEFAULT_SINKS,
  };
}
