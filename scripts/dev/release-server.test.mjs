import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { managedContext } from "./managed-listener.mjs";
import {
  adapterKind,
  matchHeaders,
  parseHeaders,
  readHeaders,
  resolveStatic,
} from "./release-server.mjs";

function buildDir(files) {
  const root = mkdtempSync(join(tmpdir(), "release-build-"));
  for (const [path, contents] of Object.entries(files)) {
    mkdirSync(join(root, path, ".."), { recursive: true });
    writeFileSync(join(root, path), contents);
  }
  return root;
}

test("serves exact files, .html routes and directory indexes", () => {
  const root = buildDir({
    "200.html": "spa",
    "about.html": "about",
    "docs/index.html": "docs",
    "_app/immutable/app.js": "js",
  });
  assert.equal(resolveStatic(root, "/_app/immutable/app.js"), join(root, "_app/immutable/app.js"));
  assert.equal(resolveStatic(root, "/about"), join(root, "about.html"));
  assert.equal(resolveStatic(root, "/docs/"), join(root, "docs/index.html"));
  assert.equal(resolveStatic(root, "/about?x=1"), join(root, "about.html"));
});

test("unknown routes fall back to the SPA page", () => {
  const root = buildDir({ "index.html": "spa" });
  assert.equal(resolveStatic(root, "/admin/users/42"), join(root, "index.html"));
  assert.equal(resolveStatic(root, "/"), join(root, "index.html"));
});

test("the 200.html fallback wins over index.html", () => {
  const root = buildDir({ "200.html": "spa", "index.html": "home" });
  assert.equal(resolveStatic(root, "/missing"), join(root, "200.html"));
});

test("paths cannot escape the build directory", () => {
  const root = buildDir({ "index.html": "spa" });
  assert.equal(resolveStatic(root, "/%2e%2e/%2e%2e/etc/passwd"), join(root, "index.html"));
  assert.equal(resolveStatic(root, "/%E0%A4%A"), null);
});

test("no build output and no fallback serves nothing", () => {
  const root = buildDir({});
  assert.equal(resolveStatic(root, "/anything"), null);
});

test("_headers rules match paths, comments and overlapping wildcards", () => {
  const rules = parseHeaders(`
# App policy
/*
  X-Frame-Options: DENY
  X-Content-Type-Options: nosniff

/admin/*
  X-Frame-Options: SAMEORIGIN
  Referrer-Policy: strict-origin-when-cross-origin

/static/app.js
  Cache-Control: public, max-age=60

/projects/*/settings
  X-Project: yes
`);

  assert.deepEqual(matchHeaders(rules, "/"), {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
  });
  assert.deepEqual(matchHeaders(rules, "/admin/users?page=2"), {
    "X-Frame-Options": "SAMEORIGIN",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
  });
  assert.deepEqual(matchHeaders(rules, "/static/app.js"), {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "public, max-age=60",
  });
  assert.deepEqual(matchHeaders(rules, "/projects/42/settings"), {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "X-Project": "yes",
  });
  assert.deepEqual(matchHeaders(rules, "/admin"), {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
  });
});

test("malformed _headers files are rejected with their line", () => {
  assert.throws(
    () => parseHeaders("/*\n  X-Frame-Options\n", "app/_headers"),
    /app\/_headers:2: malformed header line/,
  );
  assert.throws(
    () => parseHeaders("  X-Frame-Options: DENY\n", "app/_headers"),
    /app\/_headers:1: header line before any path rule/,
  );
  assert.throws(
    () => parseHeaders("not-a-path\n  X-Test: yes\n", "app/_headers"),
    /app\/_headers:1: malformed path rule/,
  );
  assert.throws(
    () => parseHeaders("/*\n", "app/_headers"),
    /app\/_headers:1: path rule has no headers/,
  );
  assert.throws(
    () => parseHeaders("/*\n  X-Example: snowman \u2603\n", "app/_headers"),
    /app\/_headers:2: invalid header value for X-Example/,
  );
});

test("missing _headers means no rules, malformed files fail to read", (t) => {
  const root = buildDir({ "index.html": "spa" });
  t.after(() => rmSync(root, { recursive: true, force: true }));
  assert.deepEqual(readHeaders(root), []);

  writeFileSync(join(root, "_headers"), "/*\n  MissingColon\n");
  assert.throws(() => readHeaders(root), /_headers:2: malformed header line: MissingColon/);
});

test("the build's _headers file is never served as a page", () => {
  const root = buildDir({
    "_headers": "/*\n  X-Frame-Options: DENY\n",
    "index.html": "spa",
  });
  assert.equal(resolveStatic(root, "/_headers"), null);
  assert.equal(resolveStatic(root, "/%5Fheaders"), null);
  assert.equal(resolveStatic(root, "/_headers?download=1"), null);
});

test("release build watcher coordinates snapshots across paused and failed rebuilds", async (t) => {
  const root = buildDir({
    "package.json": "{}",
    "scripts/generate-public-config.ts": "export {};",
    "node_modules/vite/package.json": '{"type":"module","exports":"./index.js"}',
    "node_modules/vite/index.js": `
      import { existsSync, mkdirSync, unlinkSync, writeFileSync } from "node:fs";
      import { setTimeout as delay } from "node:timers/promises";
      export function createBuilder() {
        const builder = {
          environments: { ssr: { name: "ssr" }, client: { name: "client" } },
          async build() {
            const listeners = new Map();
            return {
              on(name, listener) {
                if (!listeners.has(name)) listeners.set(name, []);
                listeners.get(name).push(listener);
                return this;
              },
              async emit(name, event) {
                const outcomes = [];
                for (const listener of listeners.get(name) ?? []) outcomes.push(listener(event));
                await Promise.all(outcomes);
              },
            };
          },
          async buildApp() {
            const watcher = await builder.build(builder.environments.ssr);
            const result = { close: async () => {} };
            async function runBuild(kind) {
              await watcher.emit("event", { code: "BUNDLE_START", kind });
              await watcher.emit("event", { code: "BUNDLE_END", kind, result });
            }
            watcher.on("event", async (event) => {
              if (event.code !== "BUNDLE_END") return;
              if (event.kind === "initial") {
                mkdirSync("build/static", { recursive: true });
                writeFileSync("build/index.html", "spa one");
                writeFileSync("build/static/app.js", "js one");
                writeFileSync("build/_headers", [
                  "# App policy",
                  "/*",
                  "  X-Frame-Options: DENY",
                  "  X-Content-Type-Options: nosniff",
                  "",
                  "/static/*",
                  "  X-Frame-Options: SAMEORIGIN",
                  "  Referrer-Policy: strict-origin-when-cross-origin",
                  "",
                  "/projects/*",
                  "  X-Route: projects",
                  "",
                ].join("\\n"));
              } else if (event.kind === "paused") {
                writeFileSync("build/index.html", "spa paused");
                await delay(2_200);
                writeFileSync("build/_headers", "/*\\n  X-Version: paused\\n");
              } else if (event.kind === "failed") {
                writeFileSync("build/index.html", "spa failed");
                writeFileSync("build/_headers", "/*\\n  X-Version: failed\\n");
                await delay(50);
                console.error("adapter failed");
                throw new Error("adapter failed");
              } else if (event.kind === "recovered") {
                writeFileSync("build/index.html", "spa four");
                writeFileSync("build/_headers", "/*\\n  X-Version: four\\n");
              }
            });
            await runBuild("initial");
            let busy = false;
            const commands = [
              ["command-paused", "paused"],
              ["command-failed", "failed"],
              ["command-recovered", "recovered"],
            ];
            setInterval(async () => {
              if (busy) return;
              const command = commands.find(([file]) => existsSync(file));
              if (!command) return;
              const [file, kind] = command;
              unlinkSync(file);
              busy = true;
              try {
                await runBuild(kind);
              } catch {
                // The release build swallows the failed event; no completion is sent.
              } finally {
                busy = false;
              }
            }, 50);
          },
        };
        return builder;
      }
    `,
  });
  const script = fileURLToPath(new URL("./release-server.mjs", import.meta.url));
  const child = spawn(process.execPath, [script, "--host", "127.0.0.1", "--port", "0"], {
    cwd: root, stdio: ["ignore", "pipe", "pipe"],
  });
  const exited = once(child, "exit");
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    await exited;
    rmSync(root, { recursive: true, force: true });
  });

  let log = "";
  child.stdout.on("data", (chunk) => { log += chunk; });
  child.stderr.on("data", (chunk) => { log += chunk; });
  async function waitFor(predicate, description, timeoutMs = 8_000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline && child.exitCode === null) {
      const value = await predicate();
      if (value) return value;
      await delay(50);
    }
    assert.fail(`never ${description}: ${log}`);
  }
  const base = await waitFor(() => {
    const match = log.match(/listening on 127\.0\.0\.1:(\d+)[\s\S]*serving static build/);
    return match && `http://127.0.0.1:${match[1]}`;
  }, "served the static build");

  const rootResponse = await fetch(`${base}/`);
  assert.equal(rootResponse.status, 200);
  assert.equal(await rootResponse.text(), "spa one");
  assert.equal(rootResponse.headers.get("x-frame-options"), "DENY");
  assert.equal(rootResponse.headers.get("x-content-type-options"), "nosniff");

  const nestedResponse = await fetch(`${base}/static/app.js`);
  assert.equal(nestedResponse.status, 200);
  assert.equal(await nestedResponse.text(), "js one");
  assert.equal(nestedResponse.headers.get("x-frame-options"), "SAMEORIGIN");
  assert.equal(nestedResponse.headers.get("referrer-policy"), "strict-origin-when-cross-origin");

  const fallbackResponse = await fetch(`${base}/projects/42`);
  assert.equal(fallbackResponse.status, 200);
  assert.equal(await fallbackResponse.text(), "spa one");
  assert.equal(fallbackResponse.headers.get("x-route"), "projects");
  assert.equal(fallbackResponse.headers.get("x-content-type-options"), "nosniff");

  const headersFileResponse = await fetch(`${base}/_headers`);
  assert.equal(headersFileResponse.status, 404);
  assert.equal(await headersFileResponse.text(), "not found");
  assert.equal(headersFileResponse.headers.get("x-frame-options"), "DENY");

  // A rebuild writes the new asset first, pauses for more than two 750ms
  // polls, then writes its rules and completes. The old snapshot must keep
  // serving until the watcher event handler reports completion.
  writeFileSync(join(root, "command-paused"), "");
  await waitFor(
    () => readFileSync(join(root, "build/index.html"), "utf8") === "spa paused",
    "wrote the paused rebuild asset",
  );
  await delay(1_700);
  const duringRebuild = await fetch(`${base}/`);
  assert.equal(await duringRebuild.text(), "spa one");
  assert.equal(duringRebuild.headers.get("x-version"), null);
  assert.equal(duringRebuild.headers.get("x-content-type-options"), "nosniff");

  await waitFor(async () => {
    const response = await fetch(`${base}/`);
    return await response.text() === "spa paused" && response.headers.get("x-version") === "paused";
  }, "served the rebuilt page and reread _headers");
  const rebuilt = await fetch(`${base}/`);
  assert.equal(rebuilt.headers.get("x-version"), "paused");
  assert.equal(rebuilt.headers.get("x-frame-options"), null);
  assert.equal(rebuilt.headers.get("referrer-policy"), null);

  // A failed rebuild writes plausible new files but its watcher handler
  // rejects; the server must not publish that generation.
  writeFileSync(join(root, "command-failed"), "");
  await waitFor(() => /adapter failed/.test(log), "reported the failed rebuild");
  await delay(300);
  const afterFailure = await fetch(`${base}/`);
  assert.equal(await afterFailure.text(), "spa paused");
  assert.equal(afterFailure.headers.get("x-version"), "paused");

  writeFileSync(join(root, "command-recovered"), "");
  await waitFor(async () => {
    const response = await fetch(`${base}/`);
    return await response.text() === "spa four" && response.headers.get("x-version") === "four";
  }, "served the repaired rebuild");
});

test("malformed built _headers fails the first release build even with prior output", async (t) => {
  const root = buildDir({
    "package.json": "{}",
    "scripts/generate-public-config.ts": "export {};",
    "build/index.html": "stale output",
    "build/_headers": "/*\n  X-Old: yes\n",
    "node_modules/vite/package.json": '{"type":"module","exports":"./index.js"}',
    "node_modules/vite/index.js": `
      import { mkdirSync, writeFileSync } from "node:fs";
      export function createBuilder() {
        return { buildApp() {
          mkdirSync("build", { recursive: true });
          writeFileSync("build/index.html", "spa");
          writeFileSync("build/_headers", "/*\\n  MissingColon\\n");
          setInterval(() => {}, 60_000);
        } };
      }
    `,
  });
  const old = new Date(Date.now() - 60_000);
  utimesSync(join(root, "build/index.html"), old, old);
  utimesSync(join(root, "build/_headers"), old, old);
  const script = fileURLToPath(new URL("./release-server.mjs", import.meta.url));
  const child = spawn(process.execPath, [script, "--host", "127.0.0.1", "--port", "0"], {
    cwd: root, stdio: ["ignore", "pipe", "pipe"],
  });
  const exited = once(child, "exit");
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    await exited;
    rmSync(root, { recursive: true, force: true });
  });

  let log = "";
  child.stdout.on("data", (chunk) => { log += chunk; });
  child.stderr.on("data", (chunk) => { log += chunk; });
  const [code] = await Promise.race([
    exited,
    delay(8_000).then(() => assert.fail(`malformed _headers did not fail the server: ${log}`)),
  ]);
  assert.notEqual(code, 0);
  assert.match(log, /_headers:2: malformed header line: MissingColon/);
});

test("adapter kind comes from svelte.config", () => {
  const node = buildDir({ "svelte.config.js": 'import adapter from "@sveltejs/adapter-node";' });
  const staticApp = buildDir({ "svelte.config.js": "import adapter from '@sveltejs/adapter-static';" });
  assert.equal(adapterKind(node), "node");
  assert.equal(adapterKind(staticApp), "static");
  assert.equal(adapterKind(buildDir({})), "static");
});

test("managedContext requires only bind and profile URLs, not listener report env vars", () => {
  const keys = [
    "EFFIGY_MANAGED_HOST_LISTENER_BIND",
    "EFFIGY_MANAGED_HOST_LISTENER_REPORT_FILE",
    "EFFIGY_MANAGED_HOST_LISTENER_GENERATION",
    "EFFIGY_PROFILE_GATEWAY_HTTPS_PORT",
    "EFFIGY_PROFILE_PUBLIC_URL",
    "EFFIGY_MANAGED_HOST_API_PUBLIC_URL",
    "EFFIGY_PROFILE_FRONT_PUBLIC_URL",
    "EFFIGY_PROFILE_ADMIN_PUBLIC_URL",
  ];
  const saved = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    delete process.env.EFFIGY_MANAGED_HOST_LISTENER_REPORT_FILE;
    delete process.env.EFFIGY_MANAGED_HOST_LISTENER_GENERATION;
    process.env.EFFIGY_MANAGED_HOST_LISTENER_BIND = "127.0.0.1:4173";
    process.env.EFFIGY_PROFILE_GATEWAY_HTTPS_PORT = "443";
    process.env.EFFIGY_PROFILE_PUBLIC_URL = "https://front.example.test";
    process.env.EFFIGY_MANAGED_HOST_API_PUBLIC_URL = "https://api.example.test";
    process.env.EFFIGY_PROFILE_FRONT_PUBLIC_URL = "https://front.example.test";
    process.env.EFFIGY_PROFILE_ADMIN_PUBLIC_URL = "https://admin.example.test";

    const context = managedContext();
    assert.equal(context.host, "127.0.0.1");
    assert.equal(context.port, 4173);
    assert.equal(context.gatewayPort, 443);
    assert.equal(context.publicUrl.origin, "https://front.example.test");
    assert.equal(context.apiUrl.origin, "https://api.example.test");
    assert.equal("reportPath" in context, false);
    assert.equal("generation" in context, false);
  } finally {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});


test("managedContext reads the API URL from the profile when it does not depend on the API", () => {
  const keys = [
    "EFFIGY_MANAGED_HOST_LISTENER_BIND",
    "EFFIGY_PROFILE_GATEWAY_HTTPS_PORT",
    "EFFIGY_PROFILE_PUBLIC_URL",
    "EFFIGY_MANAGED_HOST_API_PUBLIC_URL",
    "EFFIGY_PROFILE_API_PUBLIC_URL",
    "EFFIGY_PROFILE_FRONT_PUBLIC_URL",
    "EFFIGY_PROFILE_ADMIN_PUBLIC_URL",
  ];
  const saved = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    process.env.EFFIGY_MANAGED_HOST_LISTENER_BIND = "127.0.0.1:4173";
    process.env.EFFIGY_PROFILE_GATEWAY_HTTPS_PORT = "8443";
    process.env.EFFIGY_PROFILE_PUBLIC_URL = "https://front.example.test";
    process.env.EFFIGY_PROFILE_FRONT_PUBLIC_URL = "https://front.example.test";
    process.env.EFFIGY_PROFILE_ADMIN_PUBLIC_URL = "https://admin.example.test";
    process.env.EFFIGY_PROFILE_API_PUBLIC_URL = "https://api.example.test";
    delete process.env.EFFIGY_MANAGED_HOST_API_PUBLIC_URL;

    // A listener started beside the API has no dependency to report it.
    assert.equal(managedContext().apiUrl.origin, "https://api.example.test:8443");

    // A dependency's live URL still wins when Effigy supplies one.
    process.env.EFFIGY_MANAGED_HOST_API_PUBLIC_URL = "https://live-api.example.test";
    assert.equal(managedContext().apiUrl.origin, "https://live-api.example.test:8443");

    // Neither source: refuse, naming the profile variable.
    delete process.env.EFFIGY_MANAGED_HOST_API_PUBLIC_URL;
    delete process.env.EFFIGY_PROFILE_API_PUBLIC_URL;
    assert.throws(() => managedContext(), /EFFIGY_PROFILE_API_PUBLIC_URL/);
  } finally {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});


test("polls container source changes through the full Vite builder and serves settled output", async (t) => {
  const root = buildDir({
    "package.json": "{}",
    "scripts/generate-public-config.ts": "export {};",
    "node_modules/vite/package.json": '{"type":"module","exports":"./index.js"}',
    "node_modules/vite/index.js": `
      import assert from "node:assert/strict";
      import { existsSync, mkdirSync, writeFileSync } from "node:fs";
      export function createBuilder(config) {
        assert.equal(config.mode, "production");
        assert.equal(config.build.watch.chokidar.usePolling, true);
        return { buildApp() {
          mkdirSync("build", { recursive: true });
          writeFileSync("build/200.html", "first build");
          const poll = setInterval(() => {
            if (existsSync("refresh")) {
              clearInterval(poll);
              writeFileSync("build/200.html", "updated build");
              process.send?.({ type: "build-complete" });
            }
          }, 50);
          setInterval(() => {}, 60_000);
        } };
      }
    `,
  });
  const script = fileURLToPath(new URL("./release-server.mjs", import.meta.url));
  const child = spawn(process.execPath, [script, "--host", "127.0.0.1", "--port", "0"], {
    cwd: root, stdio: ["ignore", "pipe", "pipe"],
  });
  const exited = once(child, "exit");
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    await exited;
    rmSync(root, { recursive: true, force: true });
  });

  let log = "";
  child.stdout.on("data", (chunk) => { log += chunk; });
  child.stderr.on("data", (chunk) => { log += chunk; });
  async function waitForBody(expected) {
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline && child.exitCode === null) {
      const port = log.match(/listening on 127\.0\.0\.1:(\d+)/)?.[1];
      if (port && await (await fetch(`http://127.0.0.1:${port}/`)).text() === expected) return;
      await delay(75);
    }
    assert.fail(`never served ${expected}: ${log}`);
  }
  await waitForBody("first build");
  writeFileSync(join(root, "refresh"), "");
  await waitForBody("updated build");
});

test("managed listener opens only after the first production build settles", async (t) => {
  const root = buildDir({
    "package.json": "{}",
    "scripts/generate-public-config.ts": "export {};",
    "src/lib/config/public-api.generated.ts": 'export const publicApiConfig = {"apiVersion":"v1"} as const;',
    "node_modules/vite/package.json": '{"type":"module","exports":"./index.js"}',
    "node_modules/vite/index.js": `
      import { existsSync, mkdirSync, writeFileSync } from "node:fs";
      export function createBuilder() {
        return { buildApp() {
          console.log("waiting to finish first build");
          setInterval(() => {}, 60_000);
          return new Promise((resolve) => {
            const poll = setInterval(() => {
              if (!existsSync("finish")) return;
              clearInterval(poll);
              mkdirSync("build", { recursive: true });
              writeFileSync("build/200.html", "production");
              resolve();
            }, 50);
          });
        } };
      }
    `,
  });
  const script = fileURLToPath(new URL("./release-server.mjs", import.meta.url));
  const child = spawn(process.execPath, [script], {
    cwd: root, stdio: ["ignore", "pipe", "pipe"],
    env: {
      ...process.env,
      EFFIGY_MANAGED_HOST_LISTENER_BIND: "127.0.0.1:0",
      EFFIGY_PROFILE_GATEWAY_HTTPS_PORT: "443",
      EFFIGY_PROFILE_PUBLIC_URL: "https://front.example.test",
      EFFIGY_PROFILE_FRONT_PUBLIC_URL: "https://front.example.test",
      EFFIGY_PROFILE_ADMIN_PUBLIC_URL: "https://admin.example.test",
      EFFIGY_PROFILE_API_PUBLIC_URL: "https://api.example.test",
    },
  });
  const exited = once(child, "exit");
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    await exited;
    rmSync(root, { recursive: true, force: true });
  });

  let log = "";
  child.stdout.on("data", (chunk) => { log += chunk; });
  child.stderr.on("data", (chunk) => { log += chunk; });
  async function waitFor(pattern) {
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline && child.exitCode === null) {
      const match = log.match(pattern);
      if (match) return match;
      await delay(75);
    }
    assert.fail(`never matched ${pattern}: ${log}`);
  }
  await waitFor(/waiting to finish first build/);
  assert.doesNotMatch(log, /listening on/);
  writeFileSync(join(root, "finish"), "");
  const [, port] = await waitFor(/listening on 127\.0\.0\.1:(\d+)/);
  const response = await fetch(`http://127.0.0.1:${port}/`);
  assert.equal(response.status, 200);
  assert.equal(await response.text(), "production");
});
