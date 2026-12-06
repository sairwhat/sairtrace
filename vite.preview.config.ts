import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  root: "preview",
  base: "/",
  plugins: [react(), tailwindcss()],
  server: { host: "127.0.0.1", port: 1421, strictPort: true },
  build: { outDir: "../preview-dist", emptyOutDir: true },
});
