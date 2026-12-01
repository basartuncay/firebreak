import { spawn } from "node:child_process";
import { parseArgs } from "node:util";
import { startUi } from "../ui/server.js";

export async function ui(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    options: { port: { type: "string", default: "4319" }, "no-open": { type: "boolean", default: false } },
  });
  // The link carries the access token. Printed only to a terminal: an agent that starts the dashboard
  // through a pipe must not read it and approve its own calls.
  const terminal = process.stdout.isTTY === true;
  if (values["no-open"] && !terminal) {
    process.stderr.write(
      "firebreak: --no-open prints the dashboard link, which needs an interactive terminal; not started.\n",
    );
    return 1;
  }
  const { url } = await startUi({ port: Number(values.port) });
  process.stdout.write(
    terminal
      ? `Firebreak dashboard: ${url}\n(local only; the token in the link is your access key. Ctrl+C to stop.)\n`
      : "Firebreak dashboard opened in your browser. Ctrl+C to stop.\n",
  );
  if (!values["no-open"]) {
    const opener =
      process.platform === "darwin" ? "open" : process.platform === "win32" ? "explorer" : "xdg-open";
    spawn(opener, [url], { stdio: "ignore", detached: true })
      .on("error", () => {})
      .unref();
  }
  await new Promise(() => {}); // serve until interrupted
  return 0;
}
