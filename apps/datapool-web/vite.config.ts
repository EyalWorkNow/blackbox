import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The built app is served by the control API (BLACKBOX_WEB_DIR) under a CSP of
// script-src 'self' / style-src 'self': no inline scripts or styles, no source
// maps, everything under /assets/ with content hashes.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    assetsDir: "assets",
    sourcemap: false,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["src/test-setup.ts"],
  },
});
