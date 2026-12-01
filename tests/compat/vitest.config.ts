import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// Not part of `npm test`: these start real third-party MCP servers (see tests/compat/servers.ts).
export default defineConfig({
  test: {
    root: fileURLToPath(new URL("../..", import.meta.url)),
    include: ["tests/compat/**/*.test.ts"],
    testTimeout: 60_000,
    hookTimeout: 60_000,
    globalSetup: "tests/compat/setup.ts",
    // Servers start slowly (uvx, npx); a few at a time keeps the timings below honest.
    maxWorkers: 2,
  },
});
