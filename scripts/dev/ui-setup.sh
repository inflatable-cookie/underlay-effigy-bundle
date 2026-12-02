#!/bin/sh
# Hydrate the checkout's Bun dependencies before starting a UI pane.
set -eu

setup_task_name=$1
front_dir=$2
admin_dir=$3
client_dir=$4
ui_dir=$5
underlay_dir=$6
poodle_dir=$7
repo_root=$(pwd -P)
runtime_root="$repo_root/.effigy/runtime"

repo_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "$repo_root" "$1" ;;
  esac
}

lock_dir="$runtime_root/ui-setup.lock"
mkdir -p "$runtime_root"
stamp_root="$runtime_root/ui-hydration"
mkdir -p "$stamp_root"

reclaim_stale_lock_if_needed() {
  if [ -f "$lock_dir/pid" ]; then
    lock_pid=$(cat "$lock_dir/pid" 2>/dev/null || true)
    if [ -n "$lock_pid" ] && ! kill -0 "$lock_pid" 2>/dev/null; then
      rm -rf "$lock_dir"
      return 0
    fi
  fi
  if [ -n "$(find "$lock_dir" -maxdepth 0 -mmin +2 -print -quit 2>/dev/null)" ]; then
    rm -rf "$lock_dir"
  fi
}

while ! mkdir "$lock_dir" 2>/dev/null; do
  reclaim_stale_lock_if_needed
  sleep 0.2
done
printf '%s\n' "$$" > "$lock_dir/pid"

cleanup() {
  rm -rf "$lock_dir" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

package_fingerprint() {
  dir="$1"
  (
    cd "$dir"
    printf 'platform %s %s\n' "$(uname -s)" "$(uname -m)"
    if [ -f bun.lock ]; then
      cksum package.json bun.lock
    else
      cksum package.json
    fi
  ) | cksum | awk '{print $1":"$2}'
}

node_modules_satisfies_package_json() {
  dir="$1"
  if [ ! -d "$dir/node_modules" ]; then
    return 1
  fi
  bun -e '
const fs = require("node:fs");
const path = require("node:path");
const dir = process.argv[1];
const pkg = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
const names = Object.keys({ ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) });
for (const name of names) {
  if (!fs.existsSync(path.join(dir, "node_modules", ...name.split("/")))) process.exit(1);
}
' "$dir"
}

ensure_bun_install() {
  dir="$1"
  label="$2"

  if [ ! -f "$dir/package.json" ]; then
    printf '[warn] skipping %s; no package.json at %s\n' "$label" "$dir"
    return 0
  fi

  fingerprint=$(package_fingerprint "$dir")
  stamp_path="$stamp_root/$label.stamp"

  if [ -f "$stamp_path" ] \
    && [ "$(cat "$stamp_path")" = "$fingerprint" ] \
    && node_modules_satisfies_package_json "$dir"; then
    printf '[info] %s already hydrated\n' "$label"
    return 0
  fi

  printf '[info] bun install -> %s\n' "$label"
  rm -f "$stamp_path"
  (
    cd "$dir"
    bun install
  )
  printf '%s\n' "$fingerprint" > "$stamp_path"
}

# --- root workspace support -------------------------------------------------
#
# A root workspace owns one `package.json` with a non-empty `workspaces` array
# and one root `bun.lock`. Hydration is then a single frozen root install; any
# per-package install is drift.

root_workspace_members() {
  bun -e '
const fs = require("node:fs");
const path = require("node:path");
const root = process.argv[1];
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const patterns = Array.isArray(pkg.workspaces) ? pkg.workspaces : (pkg.workspaces && pkg.workspaces.packages) || [];
const out = [];
for (const pattern of patterns) {
  if (pattern.endsWith("/*")) {
    const base = path.join(root, pattern.slice(0, -2));
    if (!fs.existsSync(base)) continue;
    for (const entry of fs.readdirSync(base, { withFileTypes: true })) {
      if (entry.isDirectory() && fs.existsSync(path.join(base, entry.name, "package.json"))) {
        out.push(path.join(pattern.slice(0, -2), entry.name));
      }
    }
  } else {
    out.push(pattern);
  }
}
process.stdout.write(out.join("\n"));
' "$repo_root"
}

root_workspace_detected() {
  if [ ! -f "$repo_root/package.json" ] || [ ! -f "$repo_root/bun.lock" ]; then
    return 1
  fi
  bun -e '
const fs = require("node:fs");
const path = require("node:path");
const pkg = JSON.parse(fs.readFileSync(path.join(process.argv[1], "package.json"), "utf8"));
const ws = Array.isArray(pkg.workspaces) ? pkg.workspaces : (pkg.workspaces && pkg.workspaces.packages) || [];
if (!Array.isArray(ws) || ws.length === 0) process.exit(1);
' "$repo_root"
}

# Fingerprint every manifest the lock is meant to satisfy, not just the root
# pair. A child manifest edit without a lock update must invalidate the stamp so
# the frozen install runs and reports the mismatch.
root_workspace_fingerprint() {
  (
    cd "$repo_root"
    printf 'platform %s %s\n' "$(uname -s)" "$(uname -m)"
    cksum package.json bun.lock
    root_workspace_members | while IFS= read -r member; do
      [ -n "$member" ] || continue
      if [ -f "$member/package.json" ]; then
        cksum "$member/package.json"
      else
        printf 'missing %s/package.json\n' "$member"
      fi
    done
  ) | cksum | awk '{print $1":"$2}'
}

# A matching stamp is not enough: the installed tree can be wiped independently
# of `.effigy/runtime` (for example by resetting the isolated container volume).
root_workspace_install_satisfied() {
  if [ ! -d "$repo_root/node_modules" ]; then
    return 1
  fi
  members=$(root_workspace_members)
  bun -e '
const fs = require("node:fs");
const path = require("node:path");
const root = process.argv[1];
const members = (process.argv[2] || "").split("\n").filter(Boolean);
if (members.length === 0) process.exit(1);
const resolves = (dir, name) =>
  fs.existsSync(path.join(dir, "node_modules", ...name.split("/"))) ||
  fs.existsSync(path.join(root, "node_modules", ...name.split("/")));
for (const member of members) {
  const dir = path.join(root, member);
  const manifest = path.join(dir, "package.json");
  if (!fs.existsSync(manifest)) process.exit(1);
  const pkg = JSON.parse(fs.readFileSync(manifest, "utf8"));
  const names = Object.keys({ ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) });
  for (const name of names) {
    if (!resolves(dir, name)) process.exit(1);
  }
}
' "$repo_root" "$members"
}

ensure_root_workspace_install() {
  fingerprint=$(root_workspace_fingerprint)
  stamp_path="$stamp_root/workspace-root.stamp"

  if [ -f "$stamp_path" ] \
    && [ "$(cat "$stamp_path")" = "$fingerprint" ] \
    && root_workspace_install_satisfied; then
    printf '[info] root workspace already hydrated\n'
    return 0
  fi

  printf '[info] bun install --frozen-lockfile -> workspace root\n'
  rm -f "$stamp_path"
  (
    cd "$repo_root"
    bun install --frozen-lockfile
  )
  printf '%s\n' "$fingerprint" > "$stamp_path"
}

# --- flat layout helpers ----------------------------------------------------

ensure_bun_install_if_present() {
  dir="$1"
  label="$2"
  if [ -f "$dir/package.json" ]; then
    ensure_bun_install "$dir" "$label"
  fi
}

resolve_first_package_dir() {
  for dir in "$@"; do
    if [ -f "$dir/package.json" ]; then
      printf '%s\n' "$dir"
      return 0
    fi
  done
  return 1
}

ensure_svelte_sync_if_present() {
  dir="$1"
  label="$2"
  if [ ! -f "$dir/package.json" ]; then
    return 0
  fi
  if [ ! -f "$dir/svelte.config.js" ] && [ ! -f "$dir/svelte.config.ts" ]; then
    return 0
  fi
  printf '[info] svelte-kit sync -> %s\n' "$label"
  (
    cd "$dir"
    kit_cli=""
    for candidate in node_modules/@sveltejs/kit/svelte-kit.js "$repo_root/node_modules/@sveltejs/kit/svelte-kit.js"; do
      if [ -f "$candidate" ]; then kit_cli="$candidate"; break; fi
    done
    if [ -z "$kit_cli" ]; then
      printf '[error] missing @sveltejs/kit CLI in %s\n' "$dir" >&2
      exit 1
    fi
    bun "$kit_cli" sync
  )
}
# Sibling framework checkouts stay separate from the consumer's Bun workspace.
if [ -n "$underlay_dir" ]; then
  ensure_bun_install_if_present "$(repo_path "$underlay_dir")" underlay
fi
if [ -n "$poodle_dir" ]; then
  ensure_bun_install_if_present "$(repo_path "$poodle_dir")" poodle
fi

if root_workspace_detected; then
  ensure_root_workspace_install
else
  if [ -n "$client_dir" ]; then
    ensure_bun_install_if_present "$(repo_path "$client_dir")" "$client_dir"
  else
    for dir in app-client acme-client client; do
      ensure_bun_install_if_present "$repo_root/$dir" "$dir"
    done
  fi
  if [ -n "$ui_dir" ]; then
    ensure_bun_install_if_present "$(repo_path "$ui_dir")" "$ui_dir"
  else
    for dir in app-ui acme-ui ui; do
      ensure_bun_install_if_present "$repo_root/$dir" "$dir"
    done
  fi
fi

resolve_pane_dir() {
  pane=$1
  configured_dir=$2
  if [ -n "$configured_dir" ]; then
    resolve_first_package_dir "$(repo_path "$configured_dir")"
  else
    resolve_first_package_dir "$repo_root/app-$pane" "$repo_root/acme-$pane" "$repo_root/$pane"
  fi
}

case "$setup_task_name" in
  front|admin)
    if [ "$setup_task_name" = front ]; then
      selected_dir=$(resolve_pane_dir front "$front_dir") || selected_dir=
    else
      selected_dir=$(resolve_pane_dir admin "$admin_dir") || selected_dir=
    fi
    if [ -z "$selected_dir" ]; then
      printf '[warn] skipping %s; none of these package dirs exist\n' "$setup_task_name"
    else
      root_workspace_detected || ensure_bun_install "$selected_dir" "$setup_task_name"
      ensure_svelte_sync_if_present "$selected_dir" "$setup_task_name"
    fi
    ;;
  deps:prepare)
    root_workspace_detected && exit 0
    selected_dir=$(resolve_pane_dir front "$front_dir") || selected_dir=
    if [ -n "$selected_dir" ]; then ensure_bun_install "$selected_dir" front; fi
    selected_dir=$(resolve_pane_dir admin "$admin_dir") || selected_dir=
    if [ -n "$selected_dir" ]; then ensure_bun_install "$selected_dir" admin; fi
    ;;
  *)
    printf '[error] unsupported UI setup target %s\n' "$setup_task_name" >&2
    exit 1
    ;;
esac
