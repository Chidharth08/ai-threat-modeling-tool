import { context } from "esbuild";
import { cp, mkdir, rm } from "node:fs/promises";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const output = resolve(root, "dist");
const watch = process.argv.includes("--watch");

await rm(output, { recursive: true, force: true });
await mkdir(resolve(output, "assets"), { recursive: true });
await cp(resolve(root, "index.html"), resolve(output, "index.html"));

const build = await context({
  entryPoints: [resolve(root, "src/main.tsx")],
  bundle: true,
  format: "esm",
  minify: !watch,
  sourcemap: watch,
  outdir: resolve(output, "assets"),
  entryNames: "app",
  assetNames: "[name]",
});

if (watch) {
  await build.watch();
  console.log("Watching frontend sources. Refresh http://127.0.0.1:8000 after changes.");
} else {
  await build.rebuild();
  await build.dispose();
}
