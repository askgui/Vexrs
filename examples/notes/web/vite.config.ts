
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  resolve: {
    dedupe: [
      "react",
      "react-dom",
      "@tanstack/react-query",
      "@connectrpc/connect-query",
    ],
  },
  server: {
    port: 5173,
    strictPort: true,
  },
});