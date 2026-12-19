#!/usr/bin/env node
// Serve a SvelteKit app's production build with no Vite dev server in the
// request path. Vite only builds: `vite build` in watch mode rebuilds the
// production output on save, and this process serves whatever the adapter
// last wrote. No HMR; refresh the browser after a rebuild.
//
//   adapter-static  build/ is served directly with the SPA fallback page.
//   adapter-node    build/index.js runs as a child on a private port behind
//                   this server and restarts after each rebuild.
//
// Run as an Effigy managed host listener (hybrid release), or with
// `--host H --port N` on a fixed port (container release).

import { spawn } from "node:child_process";
import {
  cpSync,
  createReadStream,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import { createServer, request, validateHeaderName, validateHeaderValue } from "node:http";
import { connect, createServer as createNetServer } from "node:net";
import { tmpdir } from "node:os";
import { extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  generatePublicConfig,
  managedContext,
  scopePublicConfig,
  untilSignal,
} from "./managed-listener.mjs";

const BUILD_DIR = resolve(process.env.EFFIGY_RELEASE_BUILD_DIR || "build");
const FALLBACKS = ["200.html", "index.html", "404.html"];
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".avif": "image/avif",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml",
  ".webmanifest": "application/manifest+json",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".map": "application/json",
};

const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function headersError(message) {
  const error = new Error(message);
  error.code = "EFFIGY_HEADERS";
  return error;
}

/** Parse an adapter-static `_headers` file into ordered path rules. */
export function parseHeaders(text, source = "_headers") {
  const rules = [];
  let current = null;
  const fail = (line, message) => {
    throw headersError(`${source}:${line}: ${message}`);
  };
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index];
    const trimmed = raw.trim();
    const line = index + 1;
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (/^[ \t]/.test(raw)) {
      if (!current) fail(line, "header line before any path rule");
      const separator = trimmed.indexOf(":");
      if (separator <= 0) fail(line, `malformed header line: ${trimmed}`);
      const name = trimmed.slice(0, separator).trim();
      if (!HEADER_NAME.test(name)) fail(line, `invalid header name: ${name}`);
      const value = trimmed.slice(separator + 1).trim();
      try {
        validateHeaderName(name);
        validateHeaderValue(name, value);
      } catch (error) {
        fail(line, `invalid header value for ${name}: ${error?.message || error}`);
      }
      current.headers.push({ name, value });
      continue;
    }
    if (!trimmed.startsWith("/")) fail(line, `malformed path rule: ${trimmed}`);
    if (/\s/.test(trimmed) || /[\u0000-\u001F\u007F]/.test(trimmed)) fail(line, `invalid path pattern: ${trimmed}`);
    if (current && current.headers.length === 0) fail(current.line, `path rule has no headers: ${current.pattern}`);
    const pattern = trimmed;
    const expression = pattern.split("*").map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*");
    current = { pattern, regex: new RegExp(`^${expression}$`), headers: [], line };
    rules.push(current);
  }
  if (current && current.headers.length === 0) fail(current.line, `path rule has no headers: ${current.pattern}`);
  return rules;
}

function urlPath(url) {
  const raw = (url || "/").split(/[?#]/, 1)[0] || "/";
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/** Headers from every matching rule in order; a later rule replaces the same name. */
export function matchHeaders(rules, url) {
  const path = urlPath(url);
  const matched = new Map();
  for (const rule of rules) {
    if (!rule.regex.test(path)) continue;
    for (const { name, value } of rule.headers) matched.set(name.toLowerCase(), [name, value]);
  }
  return Object.fromEntries(matched.values());
}

/** Read the build's `_headers`, treating a missing file as no rules. */
export function readHeaders(buildDir, source = join(buildDir, "_headers")) {
  let text;
  try {
    text = readFileSync(source, "utf8");
  } catch (error) {
    if (error?.code === "ENOENT") return [];
    throw headersError(`could not read ${source}: ${error?.message || error}`);
  }
  return parseHeaders(text, source);
}

function mergeHeaders(base, extra) {
  const merged = new Map(Object.entries(base).map(([name, value]) => [name.toLowerCase(), [name, value]]));
  for (const [name, value] of Object.entries(extra)) merged.set(name.toLowerCase(), [name, value]);
  return Object.fromEntries(merged.values());
}

const log = (message) => console.log(`[release] ${message}`);

function args(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 1) {
    const [key, value] = [argv[index], argv[index + 1]];
    if (key === "--host" || key === "--port") {
      options[key.slice(2)] = value;
      index += 1;
    } else throw new Error(`unknown argument ${key}`);
  }
  return options;
}

/** A path under BUILD_DIR to serve for this URL path, or null. */
export function resolveStatic(buildDir, urlPath) {
  let decoded;
  try {
    decoded = decodeURIComponent(urlPath.split("?")[0]);
  } catch {
    return null;
  }
  const relative = normalize(decoded).replace(/^([/\\])+/, "");
  if (relative.replace(/[\\/]+$/, "").toLowerCase() === "_headers") return null;
  const base = resolve(buildDir);
  for (const candidate of [relative, `${relative}.html`, join(relative, "index.html")]) {
    const full = resolve(base, candidate);
    if (full !== base && !full.startsWith(base + sep)) return null;
    if (existsSync(full) && statSync(full).isFile()) return full;
  }
  const fallback = FALLBACKS.map((name) => join(base, name)).find((path) => existsSync(path));
  return fallback || null;
}

const staticSnapshots = new Set();

function releaseSnapshot(snapshot) {
  if (!snapshot.retired || snapshot.references > 0) return;
  if (!staticSnapshots.delete(snapshot)) return;
  rmSync(snapshot.parent, { recursive: true, force: true });
}

function retireSnapshot(snapshot) {
  snapshot.retired = true;
  releaseSnapshot(snapshot);
}

function createStaticSnapshot(buildDir) {
  const parent = mkdtempSync(join(tmpdir(), "release-build-"));
  const dir = join(parent, "build");
  try {
    cpSync(buildDir, dir, { recursive: true });
  } catch (error) {
    rmSync(parent, { recursive: true, force: true });
    throw error;
  }
  return { parent, dir, rules: [], references: 0, retired: false };
}

function cleanupSnapshots() {
  for (const snapshot of staticSnapshots) rmSync(snapshot.parent, { recursive: true, force: true });
  staticSnapshots.clear();
}

function serveStatic(req, res, snapshot) {
  const url = req.url || "/";
  snapshot.references += 1;
  res.once("close", () => {
    snapshot.references -= 1;
    releaseSnapshot(snapshot);
  });
  const applied = matchHeaders(snapshot.rules, url);
  const file = resolveStatic(snapshot.dir, url);
  if (!file) {
    res.writeHead(404, mergeHeaders({ "content-type": "text/plain" }, applied)).end("not found");
    return;
  }
  const immutable = url.startsWith("/_app/immutable/");
  const headers = mergeHeaders({
    "content-type": TYPES[extname(file)] || "application/octet-stream",
    "cache-control": immutable ? "public, max-age=31536000, immutable" : "no-cache",
  }, applied);
  res.writeHead(200, headers);
  if (req.method === "HEAD") res.end();
  else createReadStream(file).pipe(res);
}

function freePort() {
  return new Promise((resolvePort, reject) => {
    const probe = createNetServer().once("error", reject).listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close(() => resolvePort(port));
    });
  });
}

async function waitForPort(port, child, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`node server exited with ${child.exitCode}`);
    const open = await new Promise((done) => {
      const socket = connect(port, "127.0.0.1", () => socket.end(() => done(true))).once("error", () => done(false));
    });
    if (open) return;
    await new Promise((wait) => setTimeout(wait, 150));
  }
  throw new Error("node server did not start listening");
}

/** adapter-node output behind this server, restarted after each rebuild. */
class NodeApp {
  constructor(env) {
    this.env = env;
    this.child = null;
    this.port = null;
  }

  async restart() {
    await this.stop();
    const port = await freePort();
    const runtime = process.env.EFFIGY_RELEASE_NODE_RUNTIME || "node";
    const child = spawn(runtime, [join(BUILD_DIR, "index.js")], {
      env: { ...process.env, ...this.env, HOST: "127.0.0.1", PORT: String(port) },
      stdio: "inherit",
    });
    this.child = child;
    await waitForPort(port, child);
    this.port = port;
  }

  async stop() {
    const child = this.child;
    this.child = null;
    this.port = null;
    if (!child || child.exitCode !== null) return;
    await new Promise((done) => {
      const timer = setTimeout(() => child.kill("SIGKILL"), 5_000);
      child.once("exit", () => {
        clearTimeout(timer);
        done();
      });
      child.kill("SIGTERM");
    });
  }

  proxy(req, res) {
    if (!this.port) {
      res.writeHead(503, { "content-type": "text/plain", "retry-after": "1" }).end("restarting after rebuild");
      return;
    }
    const upstream = request(
      { host: "127.0.0.1", port: this.port, method: req.method, path: req.url, headers: req.headers },
      (reply) => {
        res.writeHead(reply.statusCode || 502, reply.rawHeaders);
        reply.pipe(res);
      },
    );
    upstream.once("error", () => {
      if (!res.headersSent) res.writeHead(502, { "content-type": "text/plain" });
      res.end("node server unavailable");
    });
    req.pipe(upstream);
  }

  upgrade(req, socket, head) {
    if (!this.port) return socket.destroy();
    const upstream = connect(this.port, "127.0.0.1", () => {
      const lines = [`${req.method} ${req.url} HTTP/${req.httpVersion}`];
      for (let index = 0; index < req.rawHeaders.length; index += 2) {
        lines.push(`${req.rawHeaders[index]}: ${req.rawHeaders[index + 1]}`);
      }
      upstream.write(`${lines.join("\r\n")}\r\n\r\n`);
      if (head?.length) upstream.write(head);
      upstream.pipe(socket).pipe(upstream);
    });
    upstream.once("error", () => socket.destroy());
    socket.once("error", () => upstream.destroy());
  }
}

/** "node" for adapter-node apps, otherwise "static". */
export function adapterKind(cwd) {
  for (const name of ["svelte.config.js", "svelte.config.mjs", "svelte.config.ts"]) {
    const path = join(cwd, name);
    if (existsSync(path)) return /@sveltejs\/adapter-node/.test(readFileSync(path, "utf8")) ? "node" : "static";
  }
  return "static";
}

function newestMtime(dir) {
  let newest = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    newest = Math.max(newest, entry.isDirectory() ? newestMtime(path) : statSync(path).mtimeMs);
  }
  return newest;
}

function adapterStamp(kind) {
  if (!existsSync(BUILD_DIR)) return null;
  const ready = kind === "node" ? existsSync(join(BUILD_DIR, "handler.js")) : resolveStatic(BUILD_DIR, "/");
  return ready ? newestMtime(BUILD_DIR) : null;
}

/** Publish only settled adapter output written after the watcher starts. */
function watchAdapterOutput(kind, onBuilt, onStartupError) {
  let published = adapterStamp(kind);
  let previous = published;
  let hasPublished = false;
  let failedStamp = null;
  let stopped = false;
  let timer;
  async function inspect() {
    try {
      const stamp = adapterStamp(kind);
      if (stamp !== null && stamp === previous && stamp !== published && stamp !== failedStamp) {
        try {
          await onBuilt();
          published = stamp;
          hasPublished = true;
          failedStamp = null;
        } catch (error) {
          if (error?.code === "EFFIGY_HEADERS") {
            failedStamp = stamp;
            log(`could not serve the build: ${error?.message || error}`);
            if (!hasPublished) onStartupError?.(error);
          } else {
            // An adapter can remove and replace the output while it is being read.
            log(`could not serve the build: ${error?.message || error}`);
          }
        }
      }
      previous = stamp;
    } catch (error) {
      // An adapter can remove and replace the output while it is being read.
      if (error?.code !== "ENOENT") log(`could not serve the build: ${error?.message || error}`);
    } finally {
      if (!stopped) timer = setTimeout(inspect, 750);
    }
  }
  timer = setTimeout(inspect, 750);
  return () => {
    stopped = true;
    clearTimeout(timer);
  };
}

function watchBuild(cwd, polling) {
  const script = fileURLToPath(new URL("./release-build.mjs", import.meta.url));
  return spawn(process.execPath, [script, ...(polling ? ["--poll"] : [])], {
    cwd,
    stdio: "inherit",
  });
}

async function main() {
  const options = args(process.argv.slice(2));
  const managed = !options.port;
  const cwd = process.cwd();
  const context = managed ? managedContext() : null;

  // Release builds, but with this profile's hostnames and dev config.
  process.env.NODE_ENV = "production";
  generatePublicConfig(cwd);
  if (managed) {
    await scopePublicConfig(context);
    process.env.EFFIGY_PROFILE_PUBLIC_URL = context.publicUrl.origin;
    process.env.EFFIGY_PROFILE_PUBLIC_ORIGIN = "true";
  }

  // adapter-node trusts the gateway's forwarding headers for its origin, so
  // scoped worktree hostnames work without knowing them here.
  const nodeEnv = managed
    ? { ORIGIN: context.publicUrl.origin }
    : { PROTOCOL_HEADER: "x-forwarded-proto", HOST_HEADER: "x-forwarded-host" };
  const nodeApp = new NodeApp(nodeEnv);
  const builtKind = adapterKind(cwd);
  let kind = null;
  let staticState = null;

  const server = createServer((req, res) => {
    if (!kind) {
      res.writeHead(503, { "content-type": "text/plain", "retry-after": "2" }).end("first release build in progress");
    } else if (kind === "node") {
      nodeApp.proxy(req, res);
    } else {
      serveStatic(req, res, staticState);
    }
  });
  server.on("upgrade", (req, socket, head) => (kind === "node" ? nodeApp.upgrade(req, socket, head) : socket.destroy()));

  const host = managed ? context.host : options.host || "0.0.0.0";
  const port = managed ? context.port : Number(options.port);
  async function listen() {
    await new Promise((listening, reject) => server.once("error", reject).listen(port, host, listening));
    const address = server.address();
    if (managed && (!address || typeof address === "string" || address.address !== host)) {
      throw new Error("release server did not bind the requested IPv4 loopback socket");
    }
    log(`listening on ${address.address}:${address.port}`);
  }
  if (!managed) await listen();
  log(`building ${cwd}`);

  let firstBuildReady;
  const ready = new Promise((done) => { firstBuildReady = () => done(true); });
  let startupFailed;
  const startupFailure = new Promise((_, reject) => { startupFailed = reject; });
  const stopWatching = watchAdapterOutput(builtKind, async () => {
    if (builtKind === "static") {
      const rules = readHeaders(BUILD_DIR);
      const next = createStaticSnapshot(BUILD_DIR);
      next.rules = rules;
      const previous = staticState;
      staticSnapshots.add(next);
      staticState = next;
      kind = "static";
      if (previous) retireSnapshot(previous);
    } else {
      await nodeApp.restart();
      kind = "node";
    }
    firstBuildReady();
    log(`serving ${builtKind} build`);
  }, (error) => startupFailed(error));
  const watcher = watchBuild(cwd, !managed);
  const exited = new Promise((_, reject) => {
    watcher.once("error", reject);
    watcher.once("exit", (code, signal) => reject(new Error(`Vite exited (${signal || code})`)));
  });
  const stopping = untilSignal();
  try {
    // Effigy treats an HTTP status mismatch as terminal. Open the managed
    // socket only after the first production output can serve requests.
    if (managed && await Promise.race([ready, stopping.then(() => false), exited, startupFailure])) {
      await listen();
    }
    await Promise.race([stopping, exited, startupFailure]);
  } finally {
    stopWatching();
    // A watcher interrupted mid-build may take time to settle.
    setTimeout(() => process.exit(0), 8_000).unref();
    if (watcher.pid && watcher.exitCode === null && watcher.signalCode === null) {
      const settled = new Promise((done) => watcher.once("exit", done));
      watcher.kill("SIGTERM");
      const deadline = setTimeout(() => watcher.kill("SIGKILL"), 3_000);
      await settled;
      clearTimeout(deadline);
    }
    await nodeApp.stop();
    if (server.listening) {
      server.closeAllConnections?.();
      await new Promise((closed) => server.close(closed));
    }
    cleanupSnapshots();
  }
  process.exit(0);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(`release server failed: ${error?.stack || error}`);
    process.exit(1);
  });
}
