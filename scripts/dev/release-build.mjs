import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const requireFromConsumer = createRequire(join(process.cwd(), "package.json"));
const vite = await import(pathToFileURL(requireFromConsumer.resolve("vite")).href);
const polling = process.argv.includes("--poll");
const config = {
  configFile: resolve(process.env.EFFIGY_PROFILE_VITE_CONFIG || "vite.config.ts"),
  mode: "production",
  build: { watch: polling ? { chokidar: { usePolling: true, interval: 500 } } : {} },
};

// Like the Vite CLI, run the full app build so SvelteKit can prepare both
// environments and run the adapter. Vite 5 predates the app builder.
if (vite.createBuilder) {
  const builder = await vite.createBuilder(config, null);
  await builder.buildApp();
} else {
  const watcher = await vite.build(config);
  watcher.on("event", (event) => {
    if (event.code === "BUNDLE_END" || event.code === "ERROR") event.result?.close?.();
    if (event.code === "ERROR") console.error(event.error);
  });
}
