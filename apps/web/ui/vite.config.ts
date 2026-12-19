import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Served by the Supervisor gateway under CSP `script-src 'self'`: no inline scripts, no CDN assets.
export default defineConfig({
  plugins: [react()],
  base: "/",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
  },
});
