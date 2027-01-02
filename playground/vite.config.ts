import { defineConfig } from "vite";
import { resolve } from "node:path";

// CI regenerates captures into build-only HTML files and points Vite at
// them, leaving the tracked playground pages untouched. MPA: main +
// customers always both inputs (ADR-C1); base "./" retained (contingency
// ADR-C6: flip to "/agentid-core/" if A3 shows assets resolving wrongly
// under /customers/).
const generatedIndex = process.env.PLAYGROUND_INDEX;
const generatedCustomers = process.env.PLAYGROUND_CUSTOMERS;
const generatedCompare = process.env.PLAYGROUND_COMPARE;
// Compare factory (pages 2-4): same env-override scheme as the pilot —
// PLAYGROUND_COMPARE_POLICY / _DIY / _VAULTS point Vite at build-only
// copies; defaults are the tracked factory sources.
const generatedComparePolicy = process.env.PLAYGROUND_COMPARE_POLICY;
const generatedCompareDiy = process.env.PLAYGROUND_COMPARE_DIY;
const generatedCompareVaults = process.env.PLAYGROUND_COMPARE_VAULTS;
// Free tool (/tools/secret-scan/): same env-override scheme —
// PLAYGROUND_TOOL_SCAN points Vite at a build-only copy; the default is
// the tracked tool source (browser-only scan, nothing uploaded).
const generatedSecretScan = process.env.PLAYGROUND_TOOL_SCAN;
// Glossary (/glossary/): same env-override scheme — PLAYGROUND_GLOSSARY
// points Vite at a build-only copy; the default is the tracked source.
const generatedGlossary = process.env.PLAYGROUND_GLOSSARY;

export default defineConfig({
  base: "./",
  build: {
    target: "es2022",
    sourcemap: false,
    assetsInlineLimit: 8192,
    chunkSizeWarningLimit: 700,
    rollupOptions: {
      input: {
        main: resolve(process.cwd(), generatedIndex ?? "index.html"),
        customers: resolve(process.cwd(), generatedCustomers ?? "customers/index.html"),
        compare: resolve(process.cwd(), generatedCompare ?? "compare/agentid-vs-iam/index.html"),
        comparePolicy: resolve(process.cwd(), generatedComparePolicy ?? "compare/agentid-vs-policy-engines/index.html"),
        compareDiy: resolve(process.cwd(), generatedCompareDiy ?? "compare/agentid-vs-diy-hooks/index.html"),
        compareVaults: resolve(process.cwd(), generatedCompareVaults ?? "compare/agentid-vs-vaults/index.html"),
        secretScan: resolve(process.cwd(), generatedSecretScan ?? "tools/secret-scan/index.html"),
        glossary: resolve(process.cwd(), generatedGlossary ?? "glossary/index.html"),
      },
    },
  },
});
