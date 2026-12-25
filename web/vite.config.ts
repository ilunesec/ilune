import { fileURLToPath } from "node:url";

import react from "@vitejs/plugin-react";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

// In development Vite serves the app, so this stands in for the config.json that `ilune-server`
// generates. It points at the Compose stack in deploy/. Set ILUNE_DEV_API and ILUNE_DEV_ISSUER to
// point it elsewhere.
function devConfig(): Plugin {
  const settings = {
    apiBase: process.env["ILUNE_DEV_API"] ?? "http://127.0.0.1:8080",
    oidc: {
      issuer: process.env["ILUNE_DEV_ISSUER"] ?? "http://localhost:15556/dex",
      clientId: "ilune-web",
    },
  };
  return {
    name: "ilune-dev-config",
    apply: "serve",
    configureServer(server) {
      server.middlewares.use("/config.json", (_request, response) => {
        response.setHeader("Content-Type", "application/json");
        response.setHeader("Cache-Control", "no-store");
        response.end(JSON.stringify(settings));
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), devConfig()],
  resolve: {
    alias: { "@": fileURLToPath(new URL("src", import.meta.url)) },
  },
  // Dex's development client lists this address as a redirect URI.
  server: { host: "127.0.0.1", port: 5173, strictPort: true },
  build: { sourcemap: false },
  test: {
    environment: "jsdom",
    setupFiles: ["src/test/setup.ts"],
    restoreMocks: true,
    // SourceMark.test.tsx reads the stylesheet that picks a logo for each theme.
    css: { include: [/shell\.css/] },
  },
});
