#!/usr/bin/env bun
// Guest-side reader for the checkout's effective public names.
//
// Inside a container-mode guest, `effigy container hosts --json` (Effigy
// #1340) returns the same effective host map the host profiles read, with
// scoped worktree and clone names. This is the only Effigy surface read here;
// the private workspace-context schema is never parsed.
//
//   guest-hosts.mjs s3-origin <declared-url>   effective origin of that route
//   guest-hosts.mjs hostnames <declared-host>... comma-separated effective hosts
//
// Any failure exits 1 with a message on stderr and nothing on stdout, so the
// caller keeps its declared fallback. Runs under bun in the guest and under
// node for the fixture tests; keep it to the shared subset of both.

import { execFile } from "node:child_process";
import { pathToFileURL } from "node:url";

export class HostsError extends Error {}

function runEffigy(args) {
  return new Promise((resolve) => {
    execFile("effigy", args, { maxBuffer: 16 * 1024 * 1024 }, (error, stdout) => {
      resolve({ failed: error !== null, stdout: stdout ?? "" });
    });
  });
}

/** The `result` of `effigy container hosts --json`, or a HostsError. */
export async function hostsReport(effigy = runEffigy) {
  const { stdout } = await effigy(["container", "hosts", "--json"]);
  let envelope;
  try {
    envelope = JSON.parse(stdout);
  } catch {
    throw new HostsError("effigy container hosts --json printed no JSON envelope");
  }
  if (!envelope || envelope.ok !== true || !envelope.result || typeof envelope.result !== "object") {
    const detail = envelope?.error?.message ?? "no result";
    throw new HostsError(`effigy container hosts --json refused: ${detail}`);
  }
  return envelope.result;
}

/** The effective origin of the http route declared as `declared`. */
export function effectiveOrigin(report, declared) {
  const route = (report.routes ?? []).find(
    (candidate) => candidate && candidate.kind === "http" && candidate.declared === declared,
  );
  if (!route || typeof route.origin !== "string") {
    throw new HostsError(`the host map has no http route for ${declared}`);
  }
  let url;
  try {
    url = new URL(route.origin);
  } catch {
    throw new HostsError(`the host map origin for ${declared} is not a URL`);
  }
  if ((url.protocol !== "https:" && url.protocol !== "http:") || url.pathname !== "/") {
    throw new HostsError(`the host map origin for ${declared} is not a bare origin`);
  }
  return url.origin;
}

export async function s3Origin(declaredUrl, effigy = runEffigy) {
  let declared;
  try {
    declared = new URL(declaredUrl);
  } catch {
    throw new HostsError("the declared S3 public URL is not a URL");
  }
  return effectiveOrigin(await hostsReport(effigy), declared.hostname);
}

export async function effectiveHostnames(declaredHosts, effigy = runEffigy) {
  const report = await hostsReport(effigy);
  const names = [];
  for (const declared of declaredHosts) {
    const hostname = new URL(effectiveOrigin(report, declared)).hostname;
    if (!names.includes(hostname)) names.push(hostname);
  }
  return names.join(",");
}

async function main(argv) {
  const [command, ...args] = argv;
  if (command === "s3-origin" && args.length === 1) {
    process.stdout.write(`${await s3Origin(args[0])}\n`);
    return 0;
  }
  if (command === "hostnames" && args.length > 0) {
    process.stdout.write(`${await effectiveHostnames(args)}\n`);
    return 0;
  }
  process.stderr.write("usage: guest-hosts.mjs s3-origin <declared-url> | hostnames <declared-host>...\n");
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error) => {
      process.stderr.write(`guest-hosts: ${error.message}\n`);
      process.exitCode = 1;
    },
  );
}
