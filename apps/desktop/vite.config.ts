import { defineConfig } from "vitest/config";

// Everything the WebView loads is bundled locally (no CDN, no remote scripts).
export default defineConfig({
  clearScreen: false,
  server: { port: 5173, strictPort: true, host: "127.0.0.1" },
  build: {
    target: "es2022",
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    // No inlined data: URIs for assets; CSP allows only 'self'.
    assetsInlineLimit: 0,
  },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.ts"],
    // Tests read style.css?raw (print/selection rules); keep CSS content in tests.
    css: { include: [/style\.css/] },
  },
});
