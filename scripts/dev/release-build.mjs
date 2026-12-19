import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const requireFromConsumer = createRequire(join(process.cwd(), "package.json"));
const vite = await import(pathToFileURL(requireFromConsumer.resolve("vite")).href);
const polling = process.argv.includes("--poll");
const CLOSE_BUNDLE_PLUGIN = "effigy-release-build-complete";
let hasEventHandler = false;
let initialSignalled = false;
let onPostCloseBundle = null;
const config = {
  configFile: resolve(process.env.EFFIGY_PROFILE_VITE_CONFIG || "vite.config.ts"),
  mode: "production",
  build: {
    watch: {
      exclude: ["**/build/**", "**/.svelte-kit/**"],
      ...(polling ? { chokidar: { usePolling: true, interval: 500 } } : {}),
    },
  },
  plugins: [
    {
      name: CLOSE_BUNDLE_PLUGIN,
      apply: "build",
      closeBundle: {
        order: "post",
        sequential: true,
        handler(error) {
          if (error) return;
          const name = this.environment?.name;
          const isSsr = name === "ssr" || Boolean(this.environment?.config?.build?.ssr);
          if (name && !isSsr) return;
          onPostCloseBundle?.();
        },
      },
    },
  ],
};

/** Tell the release server that the adapter finished writing this build. */
function buildComplete() {
  process.send?.({ type: "build-complete" });
}

// Like the Vite CLI, run the full app build so SvelteKit can prepare both
// environments and run the adapter. Vite 5 predates the app builder.
if (vite.createBuilder) {
  const builder = await vite.createBuilder(config, null);
  const build = builder.build?.bind(builder);
  const singleEnvironment = Object.keys(builder.environments ?? {}).length <= 1;
  const hasCloseBundlePlugin = Object.values(builder.environments ?? {}).some(
    (env) => env?.plugins?.some?.((plugin) => plugin?.name === CLOSE_BUNDLE_PLUGIN),
  );
  let buildAppDone = false;
  let initialWatcherDone = false;
  let sawMonitoredWatcher = false;

  function maybeInitialComplete() {
    if (!initialSignalled && buildAppDone && (!sawMonitoredWatcher || initialWatcherDone)) {
      initialSignalled = true;
      buildComplete();
    }
  }

  // In Vite 8 (Rolldown) + SvelteKit 2, result.close() resolves before
  // SvelteKit's async closeBundle adapter finishes writing build/. A post,
  // sequential closeBundle plugin runs strictly after the adapter completes.
  onPostCloseBundle = () => {
    if (hasEventHandler) return;
    if (!initialSignalled) {
      initialWatcherDone = true;
      maybeInitialComplete();
    } else {
      buildComplete();
    }
  };

  if (build) {
    builder.build = async (environment) => {
      const result = await build(environment);
      if (!result || typeof result.on !== "function" || result.__effigyReleaseWatcher) return result;
      if (!(singleEnvironment || environment?.name === "ssr")) return result;
      result.__effigyReleaseWatcher = true;
      sawMonitoredWatcher = true;
      const on = result.on.bind(result);
      let rebuildInProgress = false;
      const pendingEvents = new WeakMap();

      // SvelteKit 3 finalises its adapter in the SSR watcher's event handler.
      // Wrap future listeners so completion fires only after those promises
      // settle, never on the first quiet filesystem poll.
      result.on = (name, listener) => {
        if (name !== "event") return on(name, listener);
        hasEventHandler = true;
        return on(name, (event) => {
          if (event?.code === "BUNDLE_START" && initialSignalled) rebuildInProgress = true;
          const outcome = listener(event);
          if (event?.code === "BUNDLE_END") {
            let promises = pendingEvents.get(event);
            if (!promises) {
              promises = [];
              pendingEvents.set(event, promises);
              queueMicrotask(() => {
                Promise.all(promises).then(() => {
                  if (!initialSignalled) {
                    initialWatcherDone = true;
                    maybeInitialComplete();
                  } else if (rebuildInProgress) {
                    rebuildInProgress = false;
                    buildComplete();
                  }
                }, () => {});
              });
            }
            promises.push(Promise.resolve(outcome));
          }
          return outcome;
        });
      };

      // Vite's own watcher closes each output; awaiting that close also waits
      // for SvelteKit 2-style closeBundle adapter runs when no post closeBundle
      // plugin hook or wrapped event handler is active.
      on("event", (event) => {
        if (event?.code === "BUNDLE_START" && initialSignalled) rebuildInProgress = true;
        if (event?.code !== "BUNDLE_END") return;
        Promise.resolve(event.result?.close?.()).then(() => {
          if (hasCloseBundlePlugin || hasEventHandler) return;
          if (!initialWatcherDone) {
            initialWatcherDone = true;
            maybeInitialComplete();
          } else if (initialSignalled && rebuildInProgress) {
            rebuildInProgress = false;
            buildComplete();
          }
        }, () => {});
      });
      return result;
    };
  }

  await builder.buildApp();
  buildAppDone = true;
  maybeInitialComplete();
} else {
  const watcher = await vite.build(config);
  watcher.on("event", async (event) => {
    if (event.code === "ERROR") {
      console.error(event.error);
      return;
    }
    if (event.code !== "BUNDLE_END") return;
    try {
      await event.result?.close?.();
    } catch (error) {
      console.error(error);
      return;
    }
    buildComplete();
  });
}
