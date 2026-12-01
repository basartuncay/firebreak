import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    // tests/compat starts real third-party servers: `npm run test:compat`, own config.
    exclude: [...configDefaults.exclude, "tests/compat/**"],
    testTimeout: 20000,
    globalSetup: "tests/helpers/build-once.ts",
  },
});
