// Fixture tests for guest-hosts.mjs. A fake `effigy` on PATH prints a canned
// `container hosts --json` envelope, so no stack is needed.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const script = join(here, "guest-hosts.mjs");

function route(declared, origin, kind = "http") {
  return { declared, origin, kind };
}

const SCOPED = {
  ok: true,
  result: {
    routes: [
      route("acme.test", "https://acme-w1234abcd.test"),
      route("admin.acme.test", "https://admin.acme-w1234abcd.test"),
      route("api.acme.test", "https://api.acme-w1234abcd.test"),
      route("s3.acme.test", "https://s3.acme-w1234abcd.test"),
      route("mailpit.acme.test", "https://mailpit.acme-w1234abcd.test"),
    ],
  },
};

const PRIMARY = {
  ok: true,
  result: {
    routes: [
      route("acme.test", "https://acme.test"),
      route("admin.acme.test", "https://admin.acme.test"),
      route("api.acme.test", "https://api.acme.test"),
      route("s3.acme.test", "https://s3.acme.test:8443"),
    ],
  },
};

/** Runs guest-hosts.mjs with a fake `effigy` that prints `envelope` (or fails). */
function guest(args, { envelope, exitCode = 0, stdout } = {}) {
  const bin = mkdtempSync(join(tmpdir(), "guest-hosts-"));
  const body = stdout ?? (envelope === undefined ? "" : JSON.stringify(envelope));
  const payload = join(bin, "payload.json");
  writeFileSync(payload, body);
  const effigy = join(bin, "effigy");
  writeFileSync(
    effigy,
    `#!/bin/sh\ncat "${payload}"\nexit ${exitCode}\n`,
  );
  chmodSync(effigy, 0o755);
  const result = spawnSync(process.execPath, [script, ...args], {
    encoding: "utf8",
    env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

test("s3-origin returns the scoped origin for a linked worktree", () => {
  const out = guest(["s3-origin", "https://s3.acme.test"], { envelope: SCOPED });
  assert.equal(out.status, 0, out.stderr);
  assert.equal(out.stdout, "https://s3.acme-w1234abcd.test\n");
});

test("s3-origin keeps a non-standard gateway port from the map", () => {
  const out = guest(["s3-origin", "https://s3.acme.test"], { envelope: PRIMARY });
  assert.equal(out.status, 0, out.stderr);
  assert.equal(out.stdout, "https://s3.acme.test:8443\n");
});

test("hostnames lists each declared app host's effective name once", () => {
  const out = guest(
    ["hostnames", "api.acme.test", "acme.test", "admin.acme.test"],
    { envelope: SCOPED },
  );
  assert.equal(out.status, 0, out.stderr);
  assert.equal(out.stdout, "api.acme-w1234abcd.test,acme-w1234abcd.test,admin.acme-w1234abcd.test\n");
});

test("hostnames on a primary-shaped map returns the declared names", () => {
  const out = guest(["hostnames", "api.acme.test", "acme.test", "admin.acme.test"], { envelope: PRIMARY });
  assert.equal(out.status, 0, out.stderr);
  assert.equal(out.stdout, "api.acme.test,acme.test,admin.acme.test\n");
});

test("a declared route missing from the map fails with nothing on stdout", () => {
  const out = guest(["hostnames", "nope.acme.test"], { envelope: SCOPED });
  assert.equal(out.status, 1);
  assert.equal(out.stdout, "");
  assert.match(out.stderr, /no http route for nope\.acme\.test/);
});

test("a non-http route with the declared name is not a match", () => {
  const envelope = { ok: true, result: { routes: [route("s3.acme.test", "https://tcp.example", "tcp")] } };
  const out = guest(["s3-origin", "https://s3.acme.test"], { envelope });
  assert.equal(out.status, 1);
  assert.equal(out.stdout, "");
});

test("an older Effigy that refuses the guest read falls back with a message", () => {
  // Old binaries answer the guest read with a refusal envelope, non-zero exit.
  const refusal = { ok: false, error: { message: "host state is masked" } };
  const out = guest(["s3-origin", "https://s3.acme.test"], { envelope: refusal, exitCode: 1 });
  assert.equal(out.status, 1);
  assert.equal(out.stdout, "");
  assert.match(out.stderr, /refused: host state is masked/);
});

test("an empty or non-JSON reply fails closed", () => {
  const out = guest(["hostnames", "acme.test"], { stdout: "not json" });
  assert.equal(out.status, 1);
  assert.equal(out.stdout, "");
  assert.match(out.stderr, /no JSON envelope/);
});

test("a map origin that is not a bare origin is refused", () => {
  const envelope = { ok: true, result: { routes: [route("acme.test", "https://acme.test/app")] } };
  const out = guest(["hostnames", "acme.test"], { envelope });
  assert.equal(out.status, 1);
  assert.match(out.stderr, /not a bare origin/);
});

test("usage errors exit 2 without touching effigy", () => {
  const out = guest(["unknown"], { envelope: SCOPED });
  assert.equal(out.status, 2);
  assert.match(out.stderr, /usage:/);
});
