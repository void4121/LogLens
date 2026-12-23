import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The build is committed and embedded in the LogLens program, so its file names must not change
// (docs/adr/0003-react-front-end.md). In development, API calls go to a running LogLens.
export default defineConfig({
  base: "/next/",
  plugins: [react(), tailwindcss()],
  server: {
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8787",
        changeOrigin: true,
        // LogLens refuses other origins, so the development page's own origin is not passed on.
        configure: proxy => proxy.on("proxyReq", request => request.removeHeader("origin")),
      },
    },
  },
  build: {
    rollupOptions: { output: { entryFileNames: "app.js", assetFileNames: "app.[ext]", inlineDynamicImports: true } },
  },
});
