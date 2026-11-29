import { defineConfig } from "vite";
import { resolve } from "node:path";

// CI regenerates captures into a build-only HTML file and points Vite at it,
// leaving the tracked playground/index.html untouched.
const generatedIndex = process.env.PLAYGROUND_INDEX;

export default defineConfig({
  base: "./",
  build: {
    target: "es2022",
    sourcemap: false,
    assetsInlineLimit: 8192,
    chunkSizeWarningLimit: 700,
    ...(generatedIndex
      ? { rollupOptions: { input: resolve(process.cwd(), generatedIndex) } }
      : {}),
  },
});
