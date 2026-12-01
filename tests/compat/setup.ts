import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import buildOnce from "../helpers/build-once.js";
import { COMPAT_DIR, SERVERS, uvxFrom } from "./servers.js";

const run = (command: string, args: string[], timeout = 600_000) => {
  const r = spawnSync(command, args, { encoding: "utf8", timeout, env: { ...process.env } });
  if (r.status !== 0) throw new Error(`${command} ${args.join(" ")} failed:\n${r.stdout}\n${r.stderr}`);
};

/**
 * Installs the pinned servers once (npm with --ignore-scripts, PyPI into uv's cache) and builds dist/.
 * Idempotent, so it can run once with network and again without (COMPAT_OFFLINE=1 skips the network).
 */
export default function setup(): void {
  buildOnce();
  mkdirSync(COMPAT_DIR, { recursive: true });
  const npm = SERVERS.filter((s) => s.registry === "npm" && !s.skipped);
  if (npm.some((s) => !existsSync(join(COMPAT_DIR, "node_modules", s.pkg, "package.json")))) {
    if (process.env.COMPAT_OFFLINE) throw new Error("npm servers missing and COMPAT_OFFLINE is set");
    run("npm", [
      "install",
      "--prefix",
      COMPAT_DIR,
      "--no-save",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      ...npm.map((s) => `${s.pkg}@${s.version}`),
    ]);
  }
  for (const s of SERVERS.filter((x) => x.registry === "pypi" && !x.skipped)) {
    // Resolves and caches the environment; later runs (UV_OFFLINE=1) start from the cache.
    run("uvx", [...uvxFrom(s), s.bin, "--help"], 300_000);
  }
}
