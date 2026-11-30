import { defineConfig, devices } from "@playwright/test";

// End-to-end journeys against the REAL local stack started by
// infra/dev/datapool/up.sh with BLACKBOX_WEB_DIR=<this app's dist>:
// control API (+ this app) + PostgreSQL + revocation ledger + Keycloak.
// BB_E2E_BASE_URL defaults to the workstream-D UI ports (57530).
export default defineConfig({
  testDir: "e2e",
  timeout: 30 * 60_000,
  expect: { timeout: 60_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  globalSetup: "./e2e/global-setup.ts",
  use: {
    baseURL: process.env.BB_E2E_BASE_URL ?? "http://127.0.0.1:57530",
    trace: "off",
    screenshot: "off",
    actionTimeout: 90_000,
    navigationTimeout: 120_000,
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
