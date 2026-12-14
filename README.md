# Underlay Effigy Bundle

Git-hosted bundle for the Underlay-style Rust + Bun workspace stack.

## Usage

In your repo's `effigy.toml`:

```toml
[bundle]
base = { type = "git", url = "git@github.com:inflatable-cookie/underlay-effigy-bundle.git" }
host = "acme.test"
workspace_subdir = "acme"
databases = ["acme", "acme_test"]
```

When `project_name` is omitted, the bundle derives one from
`<workspace_subdir>-underlay`, for example `acme-underlay`.

Use Effigy 0.19.0 or later for the current bundle. Effigy 0.18.3 selects the
`v0.18.3` compatibility tag until it is upgraded. For the behavior on older
Effigy versions, see the [bundle release contract](docs/knowledge/contracts/release.md).

## Inputs

See `bundle.toml` for the full input schema.

Key required inputs:
- `host` — Primary local hostname
- `workspace_subdir` — Repo path under `/workspace-root`
- `databases` — Postgres databases to create

Optional inputs:
- `secrets.generate_extra` — empty by default. A consumer Rhai script that
  adds its own local dev secrets after the bundle's; see
  [Local dev secrets](#local-dev-secrets).
- `browser_runtime` — Workspace image browser layer (`"none"` by default,
  `"chromium"` for the opt-in Chromium system libraries).
- `sources.siblings` — `true` by default, preserving the sibling Underlay and
  Poodle checkout workflow as pinned `[sources.*]` checkouts. Set it to
  `false` when using released packages; the bundle then emits no sibling
  source, sibling catalog, sibling validation, or `deps:prepare` setup step.
- `sources.underlay_rev` and `sources.poodle_rev` — the commits those
  checkouts are pinned to (see below).
- `profiles.test_services` — `"full"` (default) or `"postgres"`; see
  [Test stack](#test-stack).
- `profiles.test_database` — database `dev:test` uses; empty (default) is the
  first entry of `databases`.
- `checks.parallel` — `false` by default; see [Parallel checks](#parallel-checks).

All three work on any Effigy that meets the current floor, 0.19.0.

For consumers that use released Underlay and Poodle packages, opt out of
sibling checkouts in the bundle inputs:

```toml
[bundle.sources]
siblings = false
```

## Bootstrap and pinned sources

`effigy bootstrap` clones the repo, materialises its pinned sources, runs its
`setup` selectors in order, then runs `start`. The bundle sets:

```toml
[bootstrap]
setup = ["secrets init --if-missing", "container up --detach", "minio:reconcile", "deps:prepare"]
start = "dev"
```

`secrets init --if-missing` creates the vault when it is missing and is a no-op
when a valid vault already exists, so `effigy bootstrap` can be rerun without
replacing the vault. Effigy builds without this flag stop setup with an
`unknown argument` error. The current minimum is Effigy v0.19.0, which includes
the flag; a floating bundle source on Effigy v0.18.3 selects the `v0.18.3`
compatibility tag and keeps the previous setup until Effigy is upgraded.

- `deps:prepare` replaces the retired `bootstrap deps sync`. It hydrates the
  sibling checkouts, client, ui, front and admin with the same fingerprinted
  helper the dev tabs use. It exists only when `sources.siblings = true` and
  `workspace.js_root` is false. With `workspace.js_root = true`, setup runs
  `workspace:js:prepare` (one frozen root install) instead.
- A consumer `[bootstrap].setup` replaces the bundle list whole. Effigy never
  concatenates the two. Write the full order you want, for example
  `setup = ["secrets init --if-missing", "bootstrap:state"]`.
- `start` is inherited as `"dev"`. A consumer that sets no `start` keeps it.
  `effigy bootstrap --no-start` runs setup and skips start.
- With `sources.siblings = true`, `[sources.underlay]` and `[sources.poodle]`
  clone at `sources.underlay_rev` and `sources.poodle_rev`. The defaults are
  Underlay `v0.10.5` (`54975f3d87684c84ad1e9b99ec9577db4df7c675`) and Poodle
  `v0.4.11` (`3fff871e6b21a0abdd08f766cd02a440d8871f91`). Pins never float:
  `main` does not move the sibling checkouts.
- Bootstrap never resets, fetches or cleans an existing checkout. A checkout
  elsewhere, at another commit, or with local changes is reported as drift and
  left alone. `effigy bootstrap --plan` lists each source and its state.
- Use full 40-character commit SHAs. An empty pin refuses the config. Effigy
  does not check SHA shape at render, so a malformed pin fails at checkout.

Consumer override: another Underlay commit and a replacement setup list:

```toml
[bundle.sources]
underlay_rev = "<40-character commit>"

[bootstrap]
setup = ["secrets init --if-missing", "bootstrap:state"]
```

## Host development profiles (opt-in)

Run the API, front and admin on the host while services stay in containers:

```toml
[bundle.profiles]
enabled = true
dev = "hybrid"                # optional: make `effigy dev` start the hybrid profile
test_task = "acme-api/test"   # what dev:test runs
test_timeout_secs = 900
```

With `dev = "hybrid"`, `effigy dev` opens the hybrid TUI: a `services` tab
plus live `front`, `admin`, `api` and `jobs` log tabs. Quitting it stops the
stack. Each log tab tails its host-process log from the moment the tab
opens. When Effigy quarantines and replaces a log, the tab prints a
`… log restarted …` gap line and then only bytes from the new file.
`effigy dev:hybrid` starts the same stack detached, and `effigy dev:down`
stops it. The whole-stack container session remains
available as `dev:container`.

Without a terminal, say how to run it:

```sh
effigy dev --headless      # follow the run as text; stops the stack when it ends
effigy dev --detach        # start in the background and return; the stack keeps running
effigy dev stop            # after --detach: stop the run and the stack
effigy dev:down            # stop from anywhere, including a live --headless run
effigy dev:hybrid:tui status | logs <pane> [--follow] | stop    # the run's own controls
```

`dev:hybrid:session` and `dev:hybrid:release` take the same arguments. A plain
`effigy dev` without a terminal refuses with exit 2 before starting or
stopping anything, and names `--headless` and `--detach`. `--detach` returns
once the run has started, not once the stack is ready: watch
`effigy dev:hybrid:tui logs services` for the hosts list and the `[dev] ready`
line. A start that fails stops what it started. `dev status`, `dev logs` and
`dev stop` are `effigy dev` runs themselves, so they cannot start while an
attached `dev` or `dev --headless` holds the `dev` task; use `dev:down` or
`dev:hybrid:tui` for that case.

`effigy dev:hybrid:release` and `effigy dev:container:release` are the same
modes with front and admin served from production builds instead of the Vite
dev server: no HMR, and a save rebuilds the bundle (refresh to see it). The
Rust API and jobs are unchanged, and the data is shared with the dev modes.

- `effigy dev:hybrid` starts the `hybrid` services, the API, front and admin
  listeners and the background `jobs` worker; the listeners are served behind
  the gateway on the usual app hostnames. `dev:hybrid:status`,
  `dev:hybrid:logs` and `dev:hybrid:down` operate it. Use it instead of `dev`,
  not alongside it.
- `effigy dev:test` empties the test environment's storage, starts it, runs
  `test_task` once, and tears it down, even on failure or timeout. Every run
  starts from an empty database (see [Test stack](#test-stack)).
- Linked worktrees get their own scoped hostnames, ports and data
  automatically.

Profiles run on the installed Effigy, built from `main` with
`effigy bootstrap:local`; restart a running shared gateway after installing.
Native `HOST`/`PORT` managed listeners date from Effigy 0.15; the bundle itself
now requires Effigy 0.19.0 (older Effigy refuses it or falls back to an older
bundle tag); the 2026-10-15 qualification used `main` at `e91cd4c`. The app reads its public host,
CORS origins, cookie domain, database and SMTP settings from the environment
the bundle supplies; object-store settings still come from the app's own
config. See [development profiles](docs/knowledge/contracts/dev-profiles.md#opt-in-profiles)
for the full contract and adoption limits.

### Default behaviour changes

Every consumer can rerun `effigy bootstrap` after initializing a vault. Setup
uses `secrets init --if-missing` to preserve a valid existing vault. This
requires Effigy v0.19.0; Effigy v0.18.3 continues to use the `v0.18.3`
compatibility tag until upgraded.

Consumers with `profiles.enabled = true` see these without setting any new input:

- `dev:test` empties the test environment's volumes before every run (see
  [Test stack](#test-stack)); a suite that relied on rows surviving between runs
  no longer sees them.
- The `front` and `admin` listeners of the hybrid and test profiles no longer
  declare `depends_on = ["api"]` (the release profile keeps it), and `jobs` is
  declared after them. A failed API no longer withholds them, and Effigy 0.18.3
  launches independent listeners together, so they start beside the API instead
  of after it; the stack is still ready only when all listeners are.
- `dev`, `dev:hybrid:session` and `dev:hybrid:release` pass their arguments to the
  managed run, and a plain `dev` with no terminal refuses with exit 2 instead of
  printing the plan.
- `dev:down` and `dev:hybrid:down` stop the managed run as well as the profile's
  containers.
- A hybrid session whose start fails (`container hybrid up` or the object-store
  bootstrap) exits non-zero under `--headless` as soon as the failure is known,
  ends the run promptly under `--detach` instead of idling in the background,
  and still exits non-zero when an explicit stop follows it, instead of idling
  until stopped and reporting success. The interactive TUI is unchanged: it
  shows the failure and waits for the operator to quit. A session that started
  successfully still exits 0 when stopped.
- The bundle's own secret keys no longer carry the `containers` target, so a
  locked vault does not block a backing-only `effigy container up --detach` or
  the DB auto-start behind a DB-backed selector. App secrets still reach the API
  and jobs processes, now through the managed session's task delivery. Stop the
  stack before you sync (see [Refreshing the locked bundle](#refreshing-the-locked-bundle)).
- The whole-stack container sessions (`dev`/`dev:container` and
  `dev:container:release`) set `health_wait` without `health_wait_timeout_secs`,
  so a consumer override of `health_wait = false` composes instead of being
  refused; the readiness wait uses Effigy's default timeout. A consumer that
  needs a longer window sets both fields explicitly. Their UI setup steps
  reference the internal guest preparation tasks directly instead of shelling
  out through re-resolvable selectors. Pane setup steps execute inside the
  container, so a consumer session override must keep host-only preparation
  out of those slots (a host-only task there fails the session start); host
  preparation belongs in bootstrap setup and host tasks.
- The whole-stack container sessions' Rust workloads now receive the
  hybrid profile's service-connection settings as task env on the internal
  guest tasks (`workspace:rust:api`, `workspace:rust:jobs`): `DATABASE_URL`
  at the plain `postgres` service name, `SMTP_HOST=mailpit` with port 1025,
  `EFFIGY_PROFILE_S3_ENDPOINT=http://silo:9000`, `EFFIGY_PROFILE_BUCKET`,
  the declared gateway S3 public URL, and hybrid's S3 credentials
  (`minioadmin`/`minioadmin`, metadata lookup disabled). Environment wins over a
  consumer's committed `config/effigy.toml`, so a linked worktree (whose
  container DNS is scoped to its own base domain) starts the API instead
  of failing DNS on the declared `postgres.<host>` URL. Browser-facing
  origins are unchanged. The container S3 public URL is the checkout's
  effective origin: `guest-oxide.sh` reads it from the guest's
  `effigy container hosts --json` (effigy#1340), so a linked worktree's
  presigned and public object URLs use the scoped name. An Effigy without
  that command keeps the declared name and logs a warning. A consumer
  session override that replaces the API/jobs panes with its own tasks does
  not pass through these guest tasks, so it supplies its own service env on
  those tasks instead.
- The whole-stack container sessions' front and admin dev panes run the
  consumer's dev task through `scripts/dev/guest-ui-dev.sh`. The wrapper
  exports the checkout's effective app hostnames, read from the guest host
  map, as the comma-separated `EFFIGY_PROFILE_ALLOWED_HOSTS` bundle contract.
  Consumer dev-server configs must read this variable and add its hostnames to
  their allowed-host list alongside the declared hosts. The pane resolves its
  consumer selector at run time, as the Rust panes already do; its setup slot
  is unchanged. Without the host map the pane starts as before and logs a
  warning. Hybrid's managed Vite listener already allows its effective host.

Everything else in this release is opt-in: `profiles.test_services`,
`profiles.test_database` and `checks.parallel` keep today's behaviour until set.

### Refreshing the locked bundle

On an existing checkout, refresh the locked bundle before you set or check a
new input. Pulling the consumer repo does not move its locked bundle, and
`stale: false` only means the declaration matches the lock. With Effigy 0.18.3
or later, on the host — and with the stack stopped, because a stack retargeted
while it runs can keep its old `runtime.env`/`runtime.json` mounted (see
[retargeting a running stack](docs/knowledge/contracts/dev-secrets.md#retargeting-a-running-stack)):

```sh
effigy container down      # or `effigy dev:down` for a hybrid session
effigy bundle sync
effigy bundle inspect     # confirm 13859e4e or a descendant
effigy dev:test --help
```

Newer Effigy refuses a retargeted-but-running reapply with that guidance
(Effigy #1332); the published 0.18.3 does not, so stop the stack yourself.

### Test stack

`dev:test` removes the `test` environment's persistent volumes before each run
(`container test reset --wipe-data`), because a plain `reset` keeps them and a
run would see the last run's rows. Only the `test` and `test-db` environments
are ever wiped: they declare no `data_from`, so their volumes are named for the
test environment and are not the dev stack's. The dev stack's data is never
reset.

Both consumers inspected so far fit Postgres-only: Underlay Reference's
`acme-api/test:db` reads only `DATABASE_URL` (its migrator carries the baseline
schema since underlay-reference#34, so it needs no API listener or migrate step),
and Acowtancy's `farmyard/host:test:managed:smoke` needs only the database, set to
`acowtancy_test`. `full` stays the default only because other consumers' test
tasks are not visible from here and a flipped default would change them
silently; moving the default to `postgres` is a later, deliberate release.

By default `dev:test` runs the whole `test.<host>` profile: Postgres, Mailpit,
DbGate and Silo plus the API, front and admin listeners. Set

```toml
[bundle.profiles]
test_services = "postgres"
test_database = "acme_test"   # optional; defaults to the first `databases` entry
```

for a suite that needs only the database. `dev:test` then starts a
Postgres-only `test-db` environment: no listeners, no DbGate, Mailpit or
object store, and no bucket bootstrap. The database is empty, with no
migrations applied, so the selector must create its own schema (a suite whose
schema comes from the API listener starting up needs a migrate step first).
The selector receives `DATABASE_URL`
and the `EFFIGY_PROFILE_*` names the bundle declares; it receives no
`SMTP_*`, S3, public-host or CORS variables, so a suite that reads them keeps
`full`. Because it starts no API listener, `dev:test` can run while `dev`
(hybrid) is live: the full profile's API shares Effigy's `profile:api` task
lock with the hybrid API and fails with exit 75 beside it. The stack's own
`*.test` hostnames keep answering while `dev:test` starts and tears down its
database, because Effigy 0.18.3 keeps sibling environments' gateway routes
(0.18.1 and older replace the checkout's route set, which is why the floor is
0.18.3).

### Parallel checks

```toml
[bundle.checks]
parallel = true
```

Root `health` and `validate` then run the `client`, `ui`, `admin` and `front`
catalogs together (one `parallel` step, every member runs, a failing member
fails the task) after the docs, sibling and API checks. Set it only when those
catalogs do not need one another's build output and each package's `validate`
includes its `health` checks. Root `qa` keeps sibling, docs and API checks at
the root, then runs each JavaScript package's `qa` selector in parallel. Each
JavaScript package must expose a `qa` selector, which must run its own
`validate` and add package QA-only work such as a production build. This lets
root `qa` include those checks without running package validation twice.
Standalone `health` and `validate` stay complete. With `checks.parallel`
omitted or false, root `qa` keeps its current
`health` plus `validate` composition; consumers without package `qa` selectors
can leave the option off.

## Development profile tooling

`scripts/dev/` holds the bundle's profile glue: `profile_env.py` (environment
mapping and the nested API/jobs `exec`), the Vite and release-server listeners
for front and admin, and the SvelteKit public-origin hook. The Rust API and
jobs run unchanged on the loopback address Effigy reserves and passes as
`HOST`/`PORT`; there is no Rust listener adapter, report reader or startup
timer. The Vite and release listeners use Effigy's owned loopback binding,
readiness and dependency interfaces. Their checks:

```sh
effigy test:profiles                      # profile_env (including the HOST/PORT exec seam) and release-server unit tests
effigy proof:dev-profiles:public-origin   # public-origin hook security and chaining
effigy proof:bootstrap-sources            # bootstrap render/plan regression (fixtures only)
effigy proof:dns-base-domain              # DNS base-domain render regression
```

The earlier private-Effigy qualification harness is retired; its evidence is
summarised in [development profile ownership](docs/knowledge/contracts/dev-profiles.md).

## Object storage

The default object store is PGSTY Silo, a maintained MinIO fork, from the
Effigy catalog's `silo` service, run as the Compose service `silo`. Apps reach
it through `s3.<host>` (or `http://silo:9000` inside the stack), and its
console is `silo.<host>`. With the container stack running, `effigy silo:reconcile` re-applies the bucket and
CORS setup against a running stack.

The service was named `minio` until 2026-10-21. Its data lived in
`<project>-minio-data`, which is not migrated: local objects are disposable,
and a stack started after the rename gets a fresh, empty bucket. List the old
volume with `effigy container volume list --dormant` and remove it with
`effigy container volume prune --dormant`.

The `silo` service needs Effigy catalog pack 1.2.0 or later. Until that pack
is published, install it from a catalog-pack checkout:

```sh
effigy service pack install --path ../effigy-catalog-pack/pack
```

Without it, `effigy container up` fails with an unknown `silo` catalog
service. `effigy service pack rollback` returns to the previous catalog.

## Browser runtime (`browser_runtime`)

The bundle forwards `browser_runtime` to the `workspace-rust-bun` catalog
service as its `BROWSER_RUNTIME` image build arg:

```toml
[bundle]
# ... required inputs ...
browser_runtime = "chromium"
```

- `none` (default) leaves the ordinary Rust/Bun image unchanged.
- `chromium` installs Debian Bookworm Chromium runtime libraries and a
  basic font set as root at image build. Unknown values fail the image
  build.
- Changing the value requires rebuilding the workspace image (for example
  `effigy container reset --keep-data` followed by `effigy container up`)
  before the new layer takes effect. Always pass `--keep-data`: a plain
  `reset` deletes persistent named volumes, including local database data.
- The image ships no browser binary, Playwright, or Node. The consuming
  repo owns its matching browser installation into the `dev` user cache
  (for example `bunx playwright install --only-shell chromium` or the
  Playwright revision its lockfile pins), after the rebuilt image is up.

## Bundle-owned secrets

The bundle declares the shared Underlay runtime secret contract, including:

- `auth_jwt_private_key`
- `auth_jwt_public_key`
- `auth_oauth_secret_key`
- `encryption_key`
- `aws_access_key_id`
- `aws_secret_access_key`
- `ai_router_api_key`
- `smtp_password`
- `auth_google_client_secret`

Every one of them belongs to an app process. No backing service or container
entrypoint reads them: Silo uses its fixed `minioadmin` credentials, the
bucket/CORS bootstrap script reads no vault key, Mailpit takes unauthenticated
mail, and the workspace container runs `sleep infinity`. They are therefore
declared with `tasks` (plus `rhai`, and `artifacts` for the object-store pair)
and never with `containers`.

That is how they reach the app: the managed dev session delivers a task's
targeted secrets to that task's process, so `dev:container` and
`dev:container:release` — including the nested build and the API and jobs
children — hand every key to the API and jobs processes through task delivery,
not through the container environment. Container PID 1 and the backing services
get none of them, so a locked vault no longer blocks `effigy container up
--detach` or the DB auto-start behind a DB-backed selector. A `secrets =
"required"` session still refuses before it starts while the vault is locked or
holds a lone JWT half. The hybrid profiles are unchanged: their host processes
run as ordinary tasks and keep receiving the same keys.

A consumer `[secrets.keys.<name>]` override keeps its own targets. The bundle
declares only the shared contract, so a consumer that needs one of these keys in
a container entrypoint adds `containers` in its own declaration; the bundle
does not put it back. The full table and the reasoning are in the
[dev secrets contract](docs/knowledge/contracts/dev-secrets.md#targets-app-secrets-ride-the-sessions-task-delivery).

App-specific secrets should stay in the consuming repo.

### Local dev secrets

`effigy secrets init` runs the bundle's `[secrets.vault].generate` hook, and so
does a `secrets = "required"` task when the local vault is missing. The hook
stores the bundle's generated keys that are not already set, then runs the
`secrets:generate-extra` task. That task is a no-op unless a consumer names a
script:

```toml
[bundle.secrets]
generate_extra = "scripts/generate-app-secrets.rhai"
```

The script runs after the bundle keys are stored. It adds its own keys with
`secrets::set_many` and declares them under `[secrets.keys]` with the `rhai`
target. It should keep existing keys on a plain run and rotate them when its
`args` contain `--force`, the way the bundle generator does.

The full chain is also available on demand as a task, which is the only way
to pass flags to the generator (`effigy secrets init` does not pass its CLI
flags to the hook, and a `secrets = "required"` task never forwards its own
arguments to the hook):

```sh
effigy secrets:generate-dev-bundle           # refill missing bundle and extra keys
effigy secrets:generate-dev-bundle --force  # rotate everything, bundle and extra keys
```

The task runs the same script as the hook and forwards its arguments to
`secrets:generate-extra`, so `--force` rotates the consumer extra keys too.
The JWT halves always rotate together from one generation, so they stay a
matched pair: if a vault holds exactly one half, the chain refuses and tells
you to restore the matching half or rerun with `--force` to rotate both.

The bundle task carries the `-bundle` suffix on purpose: a consumer
`secrets:generate-dev` selector shadows a bundle task of the same name, so a
consumer that already owns that selector (Acowtancy does) keeps it as a
wrapper that forwards its arguments instead of forking the generator script:

```toml
[tasks."secrets:generate-dev"]
description = "Run the full local dev secret chain (bundle keys, then extra keys)"
run = [{ rhai = "scripts/forward-dev-secrets.rhai" }]
run_in = "host"
```

```rhai
// scripts/forward-dev-secrets.rhai
task::run("secrets:generate-dev-bundle", args);
```

The wrapper stays in-process on purpose: a shell `effigy ...` step spawns a
subprocess that does not inherit the vault passphrase, while `task::run`
shares the vault context and delivers the arguments as `args`. With that
wrapper, `effigy secrets:generate-dev` and `effigy secrets:generate-dev
--force` keep working exactly as before, and the wrapper resolves to the
bundle chain once the forked script is gone.

**An override makes `generate_extra` inert.** Setting `[secrets.vault].generate`
to your own hook still works, but it replaces the bundle generator, so nothing
runs `secrets:generate-extra`. Effigy prints no warning. To keep the bundle keys
and add your own, drop the override and set `generate_extra`.

The hook's ordering and failure recovery are in
[dev secrets contract](docs/knowledge/contracts/dev-secrets.md). Check the hook
with `effigy proof:secrets-generate`.
