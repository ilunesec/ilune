import { defineConfig, devices } from "@playwright/test";

// The browser test of a running stack. tools/smoke/run.sh --browser starts the stack, creates the
// accounts and passes their address and passwords in the environment.
export default defineConfig({
  testDir: ".",
  testMatch: "*.e2e.ts",
  workers: 1,
  reporter: "list",
  timeout: 120_000,
  expect: { timeout: 15_000 },
  use: {
    ...devices["Desktop Chrome"],
    baseURL: process.env["ILUNE_BROWSER_URL"] ?? "",
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
  },
});
