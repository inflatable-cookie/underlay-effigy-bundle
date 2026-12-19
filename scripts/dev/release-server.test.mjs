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

test("_headers rules match paths, comments, duplicate joining and overlapping wildcards", () => {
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
    "X-Frame-Options": "DENY, SAMEORIGIN",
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

test("! Header-Name detaches earlier matching values in file order", () => {
  const afterBroad = parseHeaders(`
/*
  Cache-Control: private, no-store
  X-Custom: global

/_app/immutable/*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable

/public/*
  ! X-Custom

/re-order/*
  X-List: first
  X-List: second
  ! X-List
  X-List: final
`);

  assert.deepEqual(matchHeaders(afterBroad, "/_app/immutable/entry/app.js"), {
    "Cache-Control": "public, max-age=31536000, immutable",
    "X-Custom": "global",
  });
  assert.deepEqual(matchHeaders(afterBroad, "/public/file.js"), {
    "Cache-Control": "private, no-store",
  });
  assert.deepEqual(matchHeaders(afterBroad, "/re-order/page"), {
    "Cache-Control": "private, no-store",
    "X-Custom": "global",
    "X-List": "final",
  });

  // A detach placed above the broader rule runs first and cannot remove what
  // the later matching rule adds; both values are joined instead.
  const beforeBroad = parseHeaders(`
/_app/immutable/*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable

/*
  Cache-Control: private, no-store
`);
  assert.deepEqual(matchHeaders(beforeBroad, "/_app/immutable/entry/app.js"), {
    "Cache-Control": "public, max-age=31536000, immutable, private, no-store",
  });
});

const DAIRY_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self' https://farmyard.acowtancy.com; frame-src 'self' https://www.youtube-nocookie.com https://player.vimeo.com; media-src 'self'; object-src 'none'; form-action 'self'; base-uri 'self'; frame-ancestors 'none'";

const DAIRY_HEADERS = `/*
  Content-Security-Policy: ${DAIRY_CSP}
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), microphone=(), payment=(), usb=()
  Cross-Origin-Opener-Policy: same-origin
  X-Dns-Prefetch-Control: off
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  Cache-Control: private, no-store

/_app/immutable/*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable
`;

const REFERENCE_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self' https://api.acme.test; frame-src 'self'; media-src 'self'; object-src 'none'; form-action 'self'; base-uri 'self'; frame-ancestors 'none'";

const REFERENCE_ADMIN_HEADERS = `/*
  Content-Security-Policy: ${REFERENCE_CSP}
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
`;

const REFERENCE_FRONT_HEADERS = `/*
  Content-Security-Policy: ${REFERENCE_CSP}
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
`;

test("consumer _headers fixtures match documented rules for / and /_app/immutable/*", () => {
  const dairy = parseHeaders(DAIRY_HEADERS, "apps/dairy/static/_headers");
  assert.deepEqual(matchHeaders(dairy, "/"), {
    "Content-Security-Policy": DAIRY_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), microphone=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "X-Dns-Prefetch-Control": "off",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Cache-Control": "private, no-store",
  });
  assert.deepEqual(matchHeaders(dairy, "/_app/immutable/entry/app.js"), {
    "Content-Security-Policy": DAIRY_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), microphone=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "X-Dns-Prefetch-Control": "off",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Cache-Control": "public, max-age=31536000, immutable",
  });

  for (const [source, fixture] of [
    ["apps/acme-admin/static/_headers", REFERENCE_ADMIN_HEADERS],
    ["apps/acme-front/static/_headers", REFERENCE_FRONT_HEADERS],
  ]) {
    const rules = parseHeaders(fixture, source);
    const expected = {
      "Content-Security-Policy": REFERENCE_CSP,
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "strict-origin-when-cross-origin",
    };
    assert.deepEqual(matchHeaders(rules, "/"), expected);
    assert.deepEqual(matchHeaders(rules, "/_app/immutable/entry/app.js"), expected);
  }
});

test("release server applies consumer _headers fixtures and skips Strict-Transport-Security", async (t) => {
  const root = buildDir({
    "package.json": "{}",
    "scripts/generate-public-config.ts": "export {};",
    "node_modules/vite/package.json": '{"type":"module","exports":"./index.js"}',
    "node_modules/vite/index.js": `
      import { mkdirSync, writeFileSync } from "node:fs";
      export function createBuilder() {
        return { buildApp() {
          mkdirSync("build/_app/immutable/entry", { recursive: true });
          mkdirSync("build/raw", { recursive: true });
          writeFileSync("build/index.html", "dairy");
          writeFileSync("build/_app/immutable/entry/app.js", "export {};");
          writeFileSync("build/raw/data.txt", "raw");
          writeFileSync("build/_headers", ${JSON.stringify(DAIRY_HEADERS + "\n/raw/*\n  ! Cache-Control\n")});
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
  async function waitForServer() {
    const deadline = Date.now() + 8_000;
    while (Date.now() < deadline && child.exitCode === null) {
      const match = log.match(/listening on 127\.0\.0\.1:(\d+)[\s\S]*serving static build/);
      if (match) return `http://127.0.0.1:${match[1]}`;
      await delay(50);
    }
    assert.fail(`never served dairy build: ${log}`);
  }
  const base = await waitForServer();

  assert.match(log, /skipping Strict-Transport-Security from _headers on the local server/);

  const rootRes = await fetch(`${base}/`);
  assert.equal(rootRes.status, 200);
  assert.equal(rootRes.headers.get("content-security-policy"), DAIRY_CSP);
  assert.equal(rootRes.headers.get("x-content-type-options"), "nosniff");
  assert.equal(rootRes.headers.get("x-frame-options"), "DENY");
  assert.equal(rootRes.headers.get("referrer-policy"), "strict-origin-when-cross-origin");
  assert.equal(rootRes.headers.get("permissions-policy"), "accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), microphone=(), payment=(), usb=()");
  assert.equal(rootRes.headers.get("cross-origin-opener-policy"), "same-origin");
  assert.equal(rootRes.headers.get("x-dns-prefetch-control"), "off");
  assert.equal(rootRes.headers.get("cache-control"), "private, no-store");
  assert.equal(rootRes.headers.get("strict-transport-security"), null);

  const assetRes = await fetch(`${base}/_app/immutable/entry/app.js`);
  assert.equal(assetRes.status, 200);
  assert.equal(assetRes.headers.get("content-security-policy"), DAIRY_CSP);
  assert.equal(assetRes.headers.get("cache-control"), "public, max-age=31536000, immutable");
  assert.equal(assetRes.headers.get("strict-transport-security"), null);

  const deepRes = await fetch(`${base}/accounts/ledger/2026`);
  assert.equal(deepRes.status, 200);
  assert.equal(deepRes.headers.get("content-security-policy"), DAIRY_CSP);
  assert.equal(deepRes.headers.get("cache-control"), "private, no-store");
  assert.equal(deepRes.headers.get("strict-transport-security"), null);

  // Detaching Cache-Control without re-setting it also removes the server default.
  const detachedRes = await fetch(`${base}/raw/data.txt`);
  assert.equal(detachedRes.status, 200);
  assert.equal(detachedRes.headers.get("cache-control"), null);
  assert.equal(detachedRes.headers.get("strict-transport-security"), null);

  const headersFileRes = await fetch(`${base}/_headers`);
  assert.equal(headersFileRes.status, 404);
  assert.equal(headersFileRes.headers.get("content-security-policy"), DAIRY_CSP);
  assert.equal(headersFileRes.headers.get("cache-control"), "private, no-store");
  assert.equal(headersFileRes.headers.get("strict-transport-security"), null);
});

test("malformed and unsupported _headers syntax is rejected with its line", () => {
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
  assert.throws(
    () => parseHeaders("/*\n  !Cache-Control\n", "app/_headers"),
    /app\/_headers:2: malformed detach header line/,
  );
  assert.throws(
    () => parseHeaders("/*\n  !  Cache-Control\n", "app/_headers"),
    /app\/_headers:2: malformed detach header line \(expected a single space after "!"\)/,
  );
  assert.throws(
    () => parseHeaders("/*\n  !\tCache-Control\n", "app/_headers"),
    /app\/_headers:2: malformed detach header line/,
  );
  assert.throws(
    () => parseHeaders("/*\n  !\n", "app/_headers"),
    /app\/_headers:2: malformed detach header line/,
  );
  assert.throws(
    () => parseHeaders("/*\n  ! Cache-Control: public\n", "app/_headers"),
    /app\/_headers:2: detach header line must not have a value/,
  );
  assert.throws(
    () => parseHeaders("/*\n  !Cache-Control: public\n", "app/_headers"),
    /app\/_headers:2: malformed detach header line/,
  );
  assert.throws(
    () => parseHeaders("/*\n  ! Bad Header\n", "app/_headers"),
    /app\/_headers:2: invalid header name: Bad Header/,
  );
  assert.throws(
    () => parseHeaders("https://example.com/*\n  X-Test: yes\n", "app/_headers"),
    /app\/_headers:1: unsupported absolute URL rule/,
  );
  assert.throws(
    () => parseHeaders("/movies/:title\n  X-Test: yes\n", "app/_headers"),
    /app\/_headers:1: unsupported placeholder syntax in path pattern/,
  );
  assert.throws(
    () => parseHeaders("/assets/*\n  X-Path: :splat\n", "app/_headers"),
    /app\/_headers:2: unsupported :splat placeholder in header value/,
  );
  assert.throws(
    () => parseHeaders("/a/*/b/*\n  X-Test: yes\n", "app/_headers"),
    /app\/_headers:1: multiple splats \(\*\) are not supported/,
  );
  assert.throws(
    () => parseHeaders(`/*\n  X-Long: ${"a".repeat(2000)}\n`, "app/_headers"),
    /app\/_headers:2: line exceeds 2000 character limit/,
  );
  const tooManyRules = Array.from({ length: 101 }, (_, i) => `/p${i}\n  X-Rule: ${i}\n`).join("\n");
  assert.throws(
    () => parseHeaders(tooManyRules, "app/_headers"),
    /app\/_headers:\d+: too many header rules \(maximum 100\)/,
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
                  "  ! X-Frame-Options",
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

test("release build waits for post closeBundle when result.close resolves early", async (t) => {
  const root = buildDir({
    "package.json": "{}",
    "scripts/generate-public-config.ts": "export {};",
    "node_modules/vite/package.json": '{"type":"module","exports":"./index.js"}',
    "node_modules/vite/index.js": `
      import assert from "node:assert/strict";
      import { existsSync, mkdirSync, unlinkSync, writeFileSync } from "node:fs";
      import { setTimeout as delay } from "node:timers/promises";
      export function createBuilder(config) {
        assert.deepEqual(config.build.watch.exclude, ["**/build/**", "**/.svelte-kit/**"]);
        const plugin = config.plugins.find((entry) => entry.name === "effigy-release-build-complete");
        assert.ok(plugin, "expected closeBundle completion plugin");
        assert.equal(plugin.closeBundle.order, "post");
        assert.equal(plugin.closeBundle.sequential, true);
        const ssrEnv = { name: "ssr", config: { build: { ssr: true } }, plugins: config.plugins };
        const builder = {
          environments: { ssr: ssrEnv },
          async build() {
            const listeners = new Map();
            return {
              on(name, listener) {
                if (!listeners.has(name)) listeners.set(name, []);
                listeners.get(name).push(listener);
                return this;
              },
              async emit(name, event) {
                for (const listener of listeners.get(name) ?? []) listener(event);
              },
            };
          },
          async buildApp() {
            const watcher = await builder.build(ssrEnv);
            const result = { close: async () => {} };
            async function runBuild(kind) {
              await watcher.emit("event", { code: "BUNDLE_START", kind });
              // Simulate Vite 8/Rolldown resolving result.close() before SvelteKit's
              // async closeBundle adapter finishes writing build/.
              await watcher.emit("event", { code: "BUNDLE_END", kind, result });
              if (kind === "initial") {
                await delay(150);
                mkdirSync("build", { recursive: true });
                writeFileSync("build/index.html", "v1");
                writeFileSync("build/_headers", "/*\\n  X-Version: v1\\n");
                plugin.closeBundle.handler.call({ environment: ssrEnv });
              } else if (kind === "error") {
                writeFileSync("build/index.html", "bad");
                plugin.closeBundle.handler.call({ environment: ssrEnv }, new Error("build failed"));
              } else if (kind === "rebuild") {
                await delay(150);
                writeFileSync("build/index.html", "v2");
                writeFileSync("build/_headers", "/*\\n  X-Version: v2\\n");
                plugin.closeBundle.handler.call({ environment: ssrEnv });
              }
            }
            await runBuild("initial");
            setInterval(async () => {
              if (existsSync("cmd-error")) {
                unlinkSync("cmd-error");
                await runBuild("error");
              } else if (existsSync("cmd-rebuild")) {
                unlinkSync("cmd-rebuild");
                await runBuild("rebuild");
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
  }, "served the initial build");
  assert.doesNotMatch(log, /could not serve the build/);
  const initial = await fetch(`${base}/`);
  assert.equal(await initial.text(), "v1");
  assert.equal(initial.headers.get("x-version"), "v1");

  writeFileSync(join(root, "cmd-error"), "");
  await waitFor(() => readFileSync(join(root, "build/index.html"), "utf8") === "bad", "wrote bad file");
  await delay(250);
  assert.equal(await (await fetch(`${base}/`)).text(), "v1");

  writeFileSync(join(root, "cmd-rebuild"), "");
  await waitFor(async () => {
    const response = await fetch(`${base}/`);
    return await response.text() === "v2" && response.headers.get("x-version") === "v2";
  }, "served the rebuilt build");
});

test("event-handler builds complete when the closeBundle plugin is also present", async (t) => {
  const root = buildDir({
    "package.json": "{}",
    "scripts/generate-public-config.ts": "export {};",
    "node_modules/vite/package.json": '{"type":"module","exports":"./index.js"}',
    "node_modules/vite/index.js": `
      import { existsSync, mkdirSync, unlinkSync, writeFileSync } from "node:fs";
      import { setTimeout as delay } from "node:timers/promises";
      export function createBuilder(config) {
        const plugin = config.plugins.find((entry) => entry.name === "effigy-release-build-complete");
        const ssrEnv = { name: "ssr", config: { build: { ssr: true } }, plugins: config.plugins };
        const clientEnv = { name: "client", config: { build: { ssr: false } }, plugins: config.plugins };
        const builder = {
          environments: { ssr: ssrEnv, client: clientEnv },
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
            const watcher = await builder.build(ssrEnv);
            const result = { close: async () => {} };
            async function runBuild(kind) {
              await watcher.emit("event", { code: "BUNDLE_START", kind });
              // Invoke the post closeBundle hook before the SvelteKit 3-style
              // async event handler finishes writing build/.
              plugin.closeBundle.handler.call({ environment: ssrEnv });
              await watcher.emit("event", { code: "BUNDLE_END", kind, result });
            }
            watcher.on("event", async (event) => {
              if (event.code !== "BUNDLE_END") return;
              if (event.kind === "initial") {
                await delay(150);
                mkdirSync("build", { recursive: true });
                writeFileSync("build/index.html", "s3-initial");
                writeFileSync("build/_headers", "/*\\n  X-Version: initial\\n");
              } else if (event.kind === "failed") {
                writeFileSync("build/index.html", "s3-failed");
                writeFileSync("build/_headers", "/*\\n  X-Version: failed\\n");
                await delay(50);
                throw new Error("adapter failed");
              } else if (event.kind === "rebuild") {
                writeFileSync("build/index.html", "s3-rebuilt");
                await delay(150);
                writeFileSync("build/_headers", "/*\\n  X-Version: rebuilt\\n");
              }
            });
            await runBuild("initial");
            let busy = false;
            setInterval(async () => {
              if (busy) return;
              const cmd = [["cmd-failed", "failed"], ["cmd-rebuild", "rebuild"]].find(([file]) => existsSync(file));
              if (!cmd) return;
              const [file, kind] = cmd;
              unlinkSync(file);
              busy = true;
              try {
                await runBuild(kind);
              } catch {
                // Swallow rejected event handler; no completion should fire.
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
  }, "served the initial event-handler build");
  assert.doesNotMatch(log, /could not serve the build/);
  const initial = await fetch(`${base}/`);
  assert.equal(await initial.text(), "s3-initial");
  assert.equal(initial.headers.get("x-version"), "initial");

  writeFileSync(join(root, "cmd-failed"), "");
  await waitFor(() => readFileSync(join(root, "build/index.html"), "utf8") === "s3-failed", "wrote failed file");
  await delay(250);
  const afterFailure = await fetch(`${base}/`);
  assert.equal(await afterFailure.text(), "s3-initial");
  assert.equal(afterFailure.headers.get("x-version"), "initial");

  writeFileSync(join(root, "cmd-rebuild"), "");
  await waitFor(async () => {
    const response = await fetch(`${base}/`);
    return await response.text() === "s3-rebuilt" && response.headers.get("x-version") === "rebuilt";
  }, "served the rebuilt event-handler build");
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
