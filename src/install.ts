import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

export type Client = "claude-desktop" | "claude-code" | "cursor";
export const CLIENTS: Client[] = ["claude-desktop", "claude-code", "cursor"];

const PACKAGE = "mcp-firebreak";

interface ServerEntry {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  [key: string]: unknown;
}

type Config = { mcpServers?: Record<string, ServerEntry>; [key: string]: unknown };

/** How client configs start Firebreak. Absolute paths by default: GUI clients often lack the shell PATH. */
export interface Launcher {
  command: string;
  args: string[];
}

export const NPX_LAUNCHER: Launcher = { command: "npx", args: ["-y", PACKAGE] };

/**
 * Only entries this tool wrote: a Firebreak launcher, then "wrap", then "--name=<key>", then "--".
 * Anything else with "wrap" in it (another tool's wrapper) is left alone by install and uninstall.
 */
function isWrapped(entry: ServerEntry): boolean {
  const args = entry.args ?? [];
  const wrap = args.indexOf("wrap");
  if (wrap < 0 || !args[wrap + 1]?.startsWith("--name=") || !args.includes("--")) return false;
  const launcher = [entry.command ?? "", ...args.slice(0, wrap)];
  return launcher.some(
    (a) => a === "firebreak" || a === PACKAGE || /[\\/](mcp-)?firebreak[\\/]dist[\\/]cli\.js$/.test(a),
  );
}

/**
 * The provenance group for every server of one config file: the client may start each wrapped server
 * from a different parent process (npx does), so the default group would split them apart.
 */
export const configGroup = (file: string): string =>
  `fbcfg-${createHash("sha256").update(resolve(file)).digest("hex").slice(0, 16)}`;

/**
 * Rewrites every stdio server entry to run behind `firebreak wrap`; keeps env and other fields. With a
 * group, adds FIREBREAK_GROUP to each wrapped entry's env (unless the entry already sets one), also to
 * entries an older version wrapped without it ("grouped"); nothing else of those is changed.
 */
export function planInstall(
  config: Config,
  launcher: Launcher = NPX_LAUNCHER,
  group?: string,
): { config: Config; wrapped: string[]; skipped: string[]; grouped: string[] } {
  const wrapped: string[] = [];
  const skipped: string[] = [];
  const grouped: string[] = [];
  const servers = config.mcpServers ?? {};
  for (const [name, entry] of Object.entries(servers)) {
    if (typeof entry?.command === "string" && isWrapped(entry) && group && !entry.env?.FIREBREAK_GROUP) {
      servers[name] = { ...entry, env: { ...entry.env, FIREBREAK_GROUP: group } };
      grouped.push(name);
      continue;
    }
    if (typeof entry?.command !== "string" || isWrapped(entry)) {
      skipped.push(name);
      continue;
    }
    servers[name] = {
      ...entry,
      ...(group && !entry.env?.FIREBREAK_GROUP ? { env: { ...entry.env, FIREBREAK_GROUP: group } } : {}),
      command: launcher.command,
      args: [...launcher.args, "wrap", `--name=${name}`, "--", entry.command, ...(entry.args ?? [])],
    };
    wrapped.push(name);
  }
  return { config, wrapped, skipped, grouped };
}

/** Inverse of planInstall: the original command and args are everything after "--". */
export function planUninstall(config: Config): { config: Config; restored: string[] } {
  const restored: string[] = [];
  for (const [name, entry] of Object.entries(config.mcpServers ?? {})) {
    if (!entry || !isWrapped(entry)) continue;
    const args = entry.args ?? [];
    const sep = args.indexOf("--");
    if (sep < 0 || sep === args.length - 1) continue;
    const [command, ...rest] = args.slice(sep + 1) as [string, ...string[]];
    const { args: _old, ...others } = entry;
    // Only the group value install wrote; an env that held nothing else was added by install too.
    if (others.env?.FIREBREAK_GROUP?.startsWith("fbcfg-")) {
      const { FIREBREAK_GROUP: _group, ...env } = others.env;
      if (Object.keys(env).length > 0) others.env = env;
      else delete others.env;
    }
    config.mcpServers![name] = rest.length ? { ...others, command, args: rest } : { ...others, command };
    restored.push(name);
  }
  return { config, restored };
}

export function applyToFile(
  file: string,
  mode: "install" | "uninstall",
  opts: { dryRun: boolean; launcher?: Launcher },
): { changed: string[]; grouped: string[]; backup?: string } {
  const text = readFileSync(file, "utf8");
  let config: Config;
  try {
    config = JSON.parse(text);
  } catch (error) {
    throw new Error(
      `${file} is not valid JSON (${(error as Error).message}); fix it first, nothing was changed`,
    );
  }
  const plan =
    mode === "install"
      ? planInstall(config, opts.launcher, configGroup(file))
      : { wrapped: planUninstall(config).restored, grouped: [] };
  const { wrapped: changed, grouped } = plan;
  if (opts.dryRun || changed.length + grouped.length === 0) return { changed, grouped };
  const backup = `${file}.firebreak-backup-${new Date().toISOString().replace(/[:.]/g, "-")}`;
  copyFileSync(file, backup);
  // Write next to the file and rename over it, so a crash never leaves a half-written config.
  // Same mode as the original (configs can hold tokens); "wx" refuses to reuse a file someone planted.
  const temp = `${file}.firebreak-tmp-${process.pid}`;
  const fileMode = statSync(file).mode & 0o777;
  writeFileSync(temp, `${JSON.stringify(config, null, 2)}\n`, { mode: fileMode, flag: "wx" });
  chmodSync(temp, fileMode);
  renameSync(temp, file);
  return { changed, grouped, backup };
}

export function clientConfigPaths(
  client: Client,
  platform: NodeJS.Platform,
  cwd: string,
  home: string,
  env: NodeJS.ProcessEnv,
): string[] {
  switch (client) {
    case "claude-desktop":
      if (platform === "darwin")
        return [join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")];
      if (platform === "win32")
        return [
          join(env.APPDATA ?? join(home, "AppData", "Roaming"), "Claude", "claude_desktop_config.json"),
        ];
      return [join(env.XDG_CONFIG_HOME ?? join(home, ".config"), "Claude", "claude_desktop_config.json")];
    case "claude-code":
      return [join(cwd, ".mcp.json")];
    case "cursor":
      return [join(home, ".cursor", "mcp.json"), join(cwd, ".cursor", "mcp.json")];
  }
}
