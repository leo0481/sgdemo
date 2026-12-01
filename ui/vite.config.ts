import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev: `pnpm dev` proxies API/SSE to the monitor daemon. Prod: the daemon serves ./dist itself.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { "/api": { target: "http://127.0.0.1:8790", changeOrigin: true } },
  },
  build: { outDir: "dist", sourcemap: false },
});
