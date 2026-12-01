import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * The real, third-party MCP servers the compatibility matrix runs Firebreak against. Versions are pinned
 * exactly (looked up 2026-12-01). These servers are other people's code: run them only in the container
 * (tests/compat/Dockerfile) or on a throwaway CI runner, never on a machine with your credentials.
 */

export const ROOT = fileURLToPath(new URL("../..", import.meta.url));
/** npm servers are installed here (with --ignore-scripts) by tests/compat/setup.ts; uv's cache sits beside them. */
export const COMPAT_DIR = process.env.COMPAT_DIR ?? join(ROOT, "node_modules/.cache/firebreak-compat");

export interface Ctx {
  /** A fresh temporary directory owned by the test. */
  dir: string;
}

export interface CompatServer {
  /** Also the name given to `firebreak wrap --name`. */
  id: string;
  registry: "npm" | "pypi";
  pkg: string;
  version: string;
  /** npm: the bin name; pypi: the console script uvx runs. */
  bin: string;
  args?: (ctx: Ctx) => string[];
  env?: (ctx: Ctx) => Record<string, string>;
  /** What the matrix exercises; everything else is not tested offline. */
  offline: string;
  /** Extra packages uvx installs beside a PyPI server (a pin that makes it start at all). */
  with?: string[];
  /** Creates what the server needs in the test's directory before it starts. */
  prepare?: (ctx: Ctx) => void;
  /** Why the launch differs from the package's README, or other facts the results depend on. */
  note?: string;
  /** Set when the server cannot run in the container at all, with the exact reason. */
  skipped?: string;
}

export const SERVERS: CompatServer[] = [
  {
    id: "filesystem",
    registry: "npm",
    pkg: "@modelcontextprotocol/server-filesystem",
    version: "2.4.1",
    bin: "mcp-server-filesystem",
    args: ({ dir }) => [dir],
    note: "declares engines.node >=24 and crashes on Node 20 (util.getSystemErrorMessage); runs on SERVER_NODE",
    offline: "everything, inside one allowed temporary directory",
  },
  {
    id: "memory",
    registry: "npm",
    pkg: "@modelcontextprotocol/server-memory",
    version: "2.2.2",
    bin: "mcp-server-memory",
    env: ({ dir }) => ({ MEMORY_FILE_PATH: join(dir, "memory.jsonl") }),
    offline: "everything, on a temporary memory file",
  },
  {
    id: "everything",
    registry: "npm",
    pkg: "@modelcontextprotocol/server-everything",
    version: "2.4.0",
    bin: "mcp-server-everything",
    args: () => ["stdio"],
    offline: "everything except get-env (prints the container environment)",
  },
  {
    id: "sequential-thinking",
    registry: "npm",
    pkg: "@modelcontextprotocol/server-sequential-thinking",
    version: "2.2.0",
    bin: "mcp-server-sequential-thinking",
    env: () => ({ DISABLE_THOUGHT_LOGGING: "true" }),
    offline: "everything",
  },
  {
    id: "github",
    registry: "npm",
    pkg: "@modelcontextprotocol/server-github",
    version: "2025.4.8",
    bin: "mcp-server-github",
    offline: "handshake and tool list only (no token, no API calls)",
  },
  {
    id: "playwright",
    registry: "npm",
    pkg: "@playwright/mcp",
    version: "0.0.86",
    bin: "playwright-mcp",
    args: ({ dir }) => ["--headless", "--isolated", "--output-dir", dir],
    offline: "handshake and tool list only (no browser is launched)",
  },
  {
    id: "context7",
    registry: "npm",
    pkg: "@upstash/context7-mcp",
    version: "4.9.1",
    bin: "context7-mcp",
    offline: "handshake and tool list only (no calls to its API)",
  },
  {
    id: "fetch",
    registry: "pypi",
    pkg: "mcp-server-fetch",
    version: "2026.11.27",
    bin: "mcp-server-fetch",
    // Loopback only: the test's page server is the one host it may reach; no Readability.js via npm.
    args: () => ["--allow-private-ips", "--allowed-hosts", "127.0.0.1", "--no-readability-js"],
    offline: "fetch from a local HTTP server started by the test",
  },
  {
    id: "git",
    registry: "pypi",
    pkg: "mcp-server-git",
    version: "2026.11.27",
    bin: "mcp-server-git",
    args: ({ dir }) => ["--repository", join(dir, "repo")],
    prepare: ({ dir }) => {
      const repo = join(dir, "repo");
      mkdirSync(repo, { recursive: true });
      const git = (...a: string[]) => execFileSync("git", ["-C", repo, ...a], { stdio: "ignore" });
      git("init", "-q", "-b", "main");
      writeFileSync(join(repo, "README.md"), "# demo\n");
      git("add", "README.md");
      git("-c", "user.name=dev", "-c", "user.email=dev@example.test", "commit", "-q", "-m", "initial");
    },
    offline: "everything, on a temporary repository (no remotes)",
  },
  {
    id: "time",
    registry: "pypi",
    pkg: "mcp-server-time",
    version: "2026.11.27",
    bin: "mcp-server-time",
    args: () => ["--local-timezone", "UTC"],
    offline: "everything",
  },
  {
    id: "sqlite",
    registry: "pypi",
    pkg: "mcp-server-sqlite",
    version: "2025.4.25",
    bin: "mcp-server-sqlite",
    args: ({ dir }) => ["--db-path", join(dir, "test.db")],
    with: ["mcp==1.30.0"],
    note: "requires mcp>=1.6.0 unbounded; with mcp 2.x (2.3.0 today) it crashes at start ('Server' object has no attribute 'list_resources'), so the matrix pins mcp==1.30.0, the last 1.x",
    offline: "everything, on a temporary database",
  },
];

export const server = (id: string): CompatServer => {
  const s = SERVERS.find((x) => x.id === id);
  if (!s) throw new Error(`no compat server ${id}`);
  return s;
};

/** The reference servers declare engines.node >=24; Firebreak itself runs on process.execPath. */
const SERVER_NODE = process.env.SERVER_NODE ?? process.execPath;

/** The script behind an npm package's bin, run with SERVER_NODE instead of its `#!/usr/bin/env node`. */
export function binScript(s: CompatServer): string {
  const dir = join(COMPAT_DIR, "node_modules", s.pkg);
  const { bin } = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  return join(dir, typeof bin === "string" ? bin : bin[s.bin]);
}

/** uvx arguments that select the pinned package (and its extra pins). */
export const uvxFrom = (s: CompatServer): string[] => [
  "--from",
  `${s.pkg}==${s.version}`,
  ...(s.with ?? []).flatMap((w) => ["--with", w]),
];

/** The command that starts the server directly (no Firebreak). */
export function launch(s: CompatServer, ctx: Ctx): { command: string; args: string[] } {
  const args = s.args?.(ctx) ?? [];
  if (s.registry === "npm") return { command: SERVER_NODE, args: [binScript(s), ...args] };
  return { command: "uvx", args: [...uvxFrom(s), s.bin, ...args] };
}
