import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { managedContext } from "./managed-listener.mjs";
import { adapterKind, resolveStatic } from "./release-server.mjs";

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
