import { defineConfig } from "tsup";

export default defineConfig([
  {
    entry: ["src/index.ts"],
    format: ["esm", "cjs"],
    dts: true,
    clean: true,
    sourcemap: true,
    target: "node20",
    splitting: false,
    treeshake: true,
    minify: false,
  },
  {
    entry: ["src/cli.ts"],
    format: ["esm"],
    target: "node20",
    clean: false,
    sourcemap: false,
    dts: false,
    minify: true,
    banner: { js: "#!/usr/bin/env node" },
  },
]);
