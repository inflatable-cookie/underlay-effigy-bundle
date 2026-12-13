# Development profiles and ownership

## Direction

The intended consumer development default is hybrid: isolated service
containers for Postgres, Silo, Mailpit and DbGate, with Rust and Bun processes
on the host. `dev:container` retains the Linux whole-stack path. `dev:test`
provides a short-lived, worktree-isolated host and service environment without
automatically running full QA.

The bundle delivers `dev:hybrid` and `dev:test` behind the opt-in
`profiles.enabled` input; see [Opt-in profiles](#opt-in-profiles). Defaults
remain container-based. Switching a consumer's `dev` default requires an
explicit migration. Container-only use remains valid.

Operator ruling (2026-10-16): hybrid moves only the apps (API, jobs, front,
admin) to the host. Postgres, Silo, Mailpit and DbGate stay the same services
on the same volumes as the container profile, so switching between `dev`
(hybrid) and `dev:container` keeps one database and one bucket per checkout.
Linked worktrees keep their own scoped data. `dev:test` stays fresh and
disposable. The bundle declares `data_from = "<container profile>"` on
`hybrid` (Effigy #193): starting either profile stops the other's data
services, and resetting or retiring `hybrid` never deletes the container
profile's volumes.

## Ownership

The bundle owns service declarations, profile-specific connection URLs,
browser origins, HMR configuration, selector wiring, and the Vite and release
listeners. The Rust API and jobs run unchanged: Effigy reserves their loopback
address and passes it as `HOST`/`PORT`, so the bundle ships no Rust listener
adapter. Effigy owns language-agnostic execution, environment delivery,
readiness and gateway ownership primitives. Oxide separately owns Rust build
and cache management. The bundle must not introduce another supervisor,
allocator, cache manager or startup timer to cover a missing Effigy primitive.

Host processes connect to services through reachable loopback endpoints.
Browser-facing HTTPS URLs are distinct from internal bind addresses. Qualified
profiles must prove SvelteKit origins and Vite HMR WebSocket connectivity
through the gateway. Host and Linux dependencies and build artifacts are not
interchangeable.

## Runtime identity and ports

An instance identity covers its checkout, runtime generation and profile.
Frontend, admin, API and additional Rust listeners have distinct owned
addresses. `listener.bind = "127.0.0.1:0"` asks Effigy to reserve a concrete
loopback port before launch, and the process reads that address as
`HOST`/`PORT`; Effigy proves the owned socket instead of trusting a free-port
probe or an adapter report. A fixed port stays the manifest's own decision and
is never reserved. A free-port probe is not a reservation.

Publish a route only after proving readiness of its owned listener. Keep the
actual address current across restart and reject foreign hostname takeover.
Cleanup affects only recorded instance resources. Neither age nor a missing
PID establishes that an allocation can be released; uncertain ownership must
remain explicit.

## Qualification boundary

Underlay Reference is the designated pilot for profile qualification and later
opt-in implementation and adoption proof. Use disposable owned checkouts,
worktrees and instances of `underlay-reference`; preserve its operator checkout
and live stack.

Operator ruling, 2026-10-15: Acowtancy adopts the hybrid profile ("Yes"),
lifting its earlier exclusion from profile testing and rollout. Its adoption
follows the same proof as Reference and compli-me (see
[Opt-in profiles](#opt-in-profiles)); its deployments, live data and volumes
stay outside development-profile work.

Use those private disposable consumer fixtures and isolated owned resources. Cover
two worktrees and a main-checkout identity starting simultaneously, occupied
ports, child restart, partial launch failure, interrupted cleanup and uncertain
ownership. Isolated teardown must preserve foreign processes and routes.
Assemble the branch from a private consumer and prove unchanged default inputs
and `sources.siblings = false`, following [release.md](release.md).

Existing live infrastructure is read-only. Profile qualification does not
authorize changes to Acow deployment, volumes, data or config; live gateway,
resolver or settings; the global executable; Queue/Nucleus scheduling; frozen
010; providers, workflows, releases or tags. Existing allocation-pruning and
consumer host-wiring findings remain separate evidence, not claimed repairs.

If supported interfaces cannot establish these properties, report the
smallest generic Effigy capability gap with an executable reproduction. A
blocked capability must not become an invented CLI or private protocol.

## Supported mechanism

Qualification on 2026-10-15 used Effigy source
`2f7b1819fd0e72afff18a6053be424719ecf71fc` and its private `effigy v0.14.1`
binary, SHA-256
`2f4f888c76f424d41cc981881bc544a14fb82f024c0c50a2e3b5022bd4fb16fc`.
The scripts required explicit source and binary paths and verified both
identities. Those are dated qualification facts, not the current admission
rule. The owning interfaces are Effigy's contract 005 managed host listener
routes and guide 063 managed host listeners/private gateway.

Effigy supports `containers.<name>.host_processes` with `listener.bind`, HTTP
readiness, a TLS route, and `depends_on`. For a listener it passes
`EFFIGY_MANAGED_HOST_LISTENER_BIND` and the reserved address as `HOST` and
`PORT`. Effigy verifies kernel ownership and readiness before publication.
Dependents receive current internal/public URLs, state file and generation
through `EFFIGY_MANAGED_HOST_<NAME>_*` and restart on dependency
endpoint/readiness changes. The answering owned socket on the reserved bind is
the entire ownership and readiness story; the bundle's managed listener
adapters neither require nor write a listener report file. Failed-generation
diagnostics describe ownership, HTTP readiness and publication phases; they are
not ownership authority.

The API host process is `profile_env.py exec <container> -- effigy
profile:api`. `profile_env.py` maps the profile environment and execs the
nested selector unchanged, so the Rust task receives the supervisor's
`HOST`/`PORT` through every maintained process boundary and binds the port
Effigy reserved. The bundle adds no second startup deadline, fallback or
report reader for it. The Vite adapter loads the application's installed
configuration, strictly binds its managed loopback address, consumes the
current API public URL, and sets browser/HMR URLs including the gateway's
actual HTTPS port. Effigy owns their lifecycle; the remaining adapters
introduce no allocator or cache manager. They are not connected to the
bundle's default `dev` selector.

`scripts/dev/sveltekit-public-origin.mjs` supplies an explicit development hook
wrapper for an HTTP Vite listener behind an HTTPS gateway. A consumer opts in
through SvelteKit's supported `kit.files.hooks.server` setting. The disposable
Reference wrapper imports/chains its original `handle` and re-exports the
original hooks, including `handleError`. It is disabled outside development
or without the explicit profile flag. The configured HTTPS origin is fixed;
Host, forwarded context and unsafe request Origin are validated against it.
The wrapper presents coherent `event.url` and `event.request.url`, retaining
path/query, method, headers, cookies and the unread body stream. Its narrowly
scoped readiness path permits Effigy's host-only authority for safe local
readiness probes. It does not widen CSRF/CORS or change the upstream transport.

Private gateway mode requires a canonical caller-owned mode-0700 root via
`EFFIGY_GATEWAY_PRIVATE_STATE_ROOT` and explicit `--private-state-root`.
Certificates/CA remain in that root without trust installation, resolver,
alias or global gateway changes. Proof clients verify the fixture CA, actual
registered certificate/SAN, explicit SNI/name resolution and reported HTTPS
port.

## Opt-in profiles

`profiles.enabled = true` adds three containers and their selectors. Omitted
or false renders the existing container stack unchanged.

- `hybrid`: Postgres, Mailpit, DbGate and Silo in containers; the API, front
  and admin run on the host as Effigy managed listeners behind the gateway, on
  the declared app hostnames, and the `jobs` worker runs as a supervised host
  process with no route. `dev:hybrid` starts it and bootstraps the media
  bucket; `dev:hybrid:status`, `dev:hybrid:logs` and `dev:hybrid:down` operate
  it.
- `test`: the same shape under `test.<host>`, minus the `jobs` worker (it
  would claim jobs the suite seeds). `dev:test` wipes its data, starts it,
  bootstraps the bucket, runs the one `profiles.test_task` selector under
  `profiles.test_timeout_secs`, and always stops the stack afterwards. It never
  implies `qa`. A run that hits the timeout exits 124. The 900s default fits a
  bounded suite; when the full suite takes longer, raise the timeout or point
  `test_task` at a bounded selector.
- `test-db` (opt-in with `profiles.test_services = "postgres"`): Postgres alone
  under `test-db.<host>`. It declares no host process, route, DbGate, Mailpit
  or Silo, so `dev:test` starts no listener and skips the bucket bootstrap, and
  the selector receives `DATABASE_URL` and the bundle's `EFFIGY_PROFILE_*`
  names only. It is the stack for a suite that needs only the database, and
  the only test stack that can run while `dev:hybrid` is live: the full `test`
  profile's API host process runs `profile:api`, the task `dev:hybrid`'s API is
  already running, and Effigy's per-task gate refuses the second run (exit 75).
  That gate is Effigy's; the bundle does not work around it.

#### Fresh test storage

Effigy's `container <name> reset` keeps persistent named volumes unless given
`--wipe-data`, so a plain reset let `dev:test` see the previous run's rows.
`dev:test` now runs `container <test|test-db> reset --wipe-data --yes` first.
The wipe is limited to those two names in `profile_env.py` and to volumes the
environment owns: the bundle declares neither with `data_from`, their project
names end `-test` and `-test-db`, and Effigy classifies only owned volumes for
`--wipe-data`, so the dev stack's, the container profile's and a borrowed
volume survive. A failed wipe stops the run before anything starts. The final
step is still `container <name> down`, so a failing or timed-out selector leaves
no running stack, and the next run's wipe empties what it left.

The `test` profile's database is `profiles.test_database` (default: the first
`databases` entry). A consumer whose suite insists on a named test database
sets it, for example `acme_test`; `EFFIGY_PROFILE_DATABASE` and `DATABASE_URL`
then name it. The database must be in `databases`.

The `front` and `admin` listeners of `hybrid` and `test` start beside the API,
not after it: they read the API's public URL from `EFFIGY_PROFILE_API_PUBLIC_URL`
(the declared route, known from the host map) unless Effigy supplies it as a
dependency's `EFFIGY_MANAGED_HOST_API_PUBLIC_URL`. They do not depend on the
API's readiness to serve, and the stack is ready only when the API, front and
admin listeners have each answered their readiness path. `jobs` still depends on
the API, and `hybrid-release` keeps both listeners behind it, since its first
build is slow either way.
Effigy launches listeners that are eligible to start without waiting for another
listener's readiness, so with no dependency the Vite listeners start beside the
API. A plain host process (no listener) holds every later entry until its own launch
settles, and `jobs` launches only after the API is ready, so `jobs` is declared
after the listeners. Earlier Effigy builds launched host processes one at a time
and held each until ready, so the same declaration still works there, with no
overlap.

The API listener is ready when `profiles.api_health_path` (default
`/v1/health`) returns 200, and front/admin when `profiles.front_health_path`
and `profiles.admin_health_path` (default `/`) do. Each must return 200 without
a session or rate limiting; use a public page such as `/login` when `/`
redirects.

`dev` and `dev:hybrid:session` pass their arguments to the session:
`--headless` follows the same run as text and stops the stack when it ends,
`--detach` starts it in the background and returns while the stack keeps running
(a start that fails stops what it started), `status` and `logs` read the run, and
`stop` stops the run and then leaves exactly one owner to tear the profile
down. Quitting or stopping the managed run
alone leaves the containers and host listeners up, which is why `dev:hybrid:down`
and `dev:down` stop the run first. With no terminal and none of those, the
session refuses with exit 2 before starting or stopping anything, naming
`--headless` and `--detach`; `EFFIGY_MANAGED_HEADLESS=1` selects headless
as for any managed task. With no terminal the wrapper does not prompt for the
vault: Effigy resolves it once before any front end, or refuses naming the
fix. `dev:hybrid:release` takes the same arguments. When the start fails, a
`--headless` caller exits promptly with the failure code (and keeps it when an
explicit stop follows), a `--detach` run ends promptly instead of idling, and
the interactive TUI keeps showing the failure until the operator quits; a
successful start still exits 0 when stopped.

Exactly one teardown owner tears the profile down per checkout, environment
and run. An attached wrapper (`--headless` or the interactive TUI) records
ownership — wrapper PID, its start fingerprint and a run token — under
`.effigy/runtime/profile-session/teardown-<container>.json` before the run
starts, and on its exit, including signals and failed starts, runs
`container <profile> down` exactly once and records the result beside it. An
explicit stop (`dev:down`, `dev:hybrid:down`, `stop`) with a live attached
wrapper requests the managed stop, then joins that cleanup and propagates
the recorded result; it never issues a second `down` to race the wrapper for
Effigy's environment gate. With no live wrapper — a `--detach` run, which
records only its run token and never a live owner, or a wrapper that is
absent or dead — the explicit stop owns the cleanup and runs `down` once.
Concurrent stops elect exactly one takeover owner with an atomic claim; the
others join its recorded result, and takeover wins are preserved under the
run token so a late-starting stop finds the outcome instead of tearing down
again — an elected winner rechecks that result under its claim before
starting, so a first stop that finished in between is propagated, never
repeated. A record whose PID is dead, whose start fingerprint no longer matches
(a reused PID, or none recorded), or whose token a replacement run has
overwritten is not a live owner, so the stop takes over instead of joining a
stranger; a replacement token (attached or detached) appearing at any point
is neither joined nor torn down, and an older wrapper exiting after a
replacement likewise leaves the record and the replacement's stack alone.
Record claims and teardown transitions are single locked, verified
sections, so a replacement cannot slip between a check and its write. A
new run's claim also waits for an already-started teardown to settle
before it lands, so a replacement never starts while the old `down` is
still acting on the same environment. Results are kept per run token and
never deleted by a claim (only week-old files are swept), and a claim
waits for a live old owner's final result before replacing its record,
so a stop joining the old run still propagates its outcome — a failed
teardown included — after the replacement has landed. The headless
failed-start code is likewise persisted under the run's token at its
teardown transition, independent of the mutable owner record, and the
shared startup-failure marker is cleared only when a new claim lands, so
owner loss and replacement cannot erase a failed start before its
joiners read it.
`down` itself runs in a short-lived child shim (`_down_child`) that
publishes the `down` exit code under the run token: a wrapper or takeover
winner killed mid-teardown still leaves its outcome recorded, and a
successor settles the in-flight shim — by its recorded PID, or by observing
the matching process when the PID record was lost — then propagates that
outcome instead of discarding it behind a second `down`. Ownership, claim
and result records are verified as written: a caller that cannot record or
publish them refuses to start or to tear down uncoordinated, and a failed
publication stays marked on the owner or claim record so joining callers
surface the failure instead of electing a silent second teardown. There is no retry around `down`: a real teardown failure
surfaces as a non-zero exit from whichever caller owns it, and a failed
headless start still exits with its recorded failure code, from the wrapper
and from a stop that joined it.

`dev:hybrid:session` is the interactive form: a managed TUI with a
`services` tab that runs `dev:hybrid` and shows the effective hosts, and one
tab each for `front`, `admin`, `api` and `jobs` following that host process's
log (the API tab shows the Rust build). Quitting the TUI always runs
`container hybrid down` in the foreground; the TUI's own shutdown grace is too
short for a stack teardown. `dev:hybrid` stays the detached form for scripts
and agents.

Operator ruling (2026-10-23): the vault passphrase is asked before the TUI
opens, never inside a tab. The services tab's `dev:hybrid` is its own Effigy
invocation, and only a task named `dev` gets prompt-free local-dev access, so
the session checks `secrets doctor` (detached from the terminal, where doctor
would prompt itself) and runs `effigy secrets unlock` first when the vault is
locked. The vault then stays unlocked until `effigy secrets lock`. This is an
interim: Effigy's native dev session (Effigy Q-007) resolves secret access
once before rendering and replaces it.

`profiles.dev = "hybrid"` makes `effigy dev` run `dev:hybrid:session` (and
`dev:down` stop the profile); the container session stays available as
`dev:container`. The default, `container`, leaves `dev` unchanged.

### Container session composition

The whole-stack session (`dev`, or `dev:container` when the hybrid profile is
the default, plus `dev:container:release`) composes with consumer overrides by
Effigy's bundle merge: bundle task fields fill in whatever the consumer leaves
unset, key by key. Two consequences follow. First, the bundle never emits one
half of a coupled pair on an overridable task: the session sets `health_wait`
without `health_wait_timeout_secs`, so a consumer that turns the wait off with
a bare `health_wait = false` inherits no stranded timeout (Effigy refuses the
pair), and a consumer that needs a non-default window sets both fields together.
Second, pane setup steps run in the guest, so they reference only the
bundle-internal guest tasks (`workspace:front:prepare`,
`workspace:admin:prepare`, `workspace:rust:api`, `workspace:rust:jobs`) by
direct task reference, never through a re-resolvable selector and never a
consumer-overridable preparation task. The runner routes the rendered setup
through `container shell`, so a setup step that resolves to a nested `effigy`
invocation executes it in the guest: a sequence-run task reference becomes
exactly such an invocation. A consumer preparation that must run on the host
(for example a host-only `workspace:js:prepare` that installs into the
checkout) cannot run in those slots; the guest refuses it live (``runs on
the host (`run_in = "host"`)`` then ``setup exited 1``) and the session
fails to start. Host preparation belongs in bootstrap setup and host tasks,
before the session enters the guest.

The Rust panes enter through the internal `workspace:rust:api` and
`workspace:rust:jobs` guest tasks, and those tasks carry the container
mode's service-connection env: `DATABASE_URL`, `SMTP_HOST`/`SMTP_PORT`,
`EFFIGY_PROFILE_BUCKET`, `EFFIGY_PROFILE_S3_ENDPOINT` and
`EFFIGY_PROFILE_S3_PUBLIC_URL`, rendered by `export.toml` and mirrored by
`profile_env.container_environment` (the fixture tests pin the two
together). Server-side addresses use the plain Compose service names
(`postgres`, `mailpit`, `silo`), which resolve in every checkout. A linked
worktree scopes its container DNS to its own base domain
(`<host>` declared, `acme-w<key>.test` effective), so a consumer's
committed `postgres.<host>` config URL does not resolve inside the guest
and the API exits on first database contact; the environment wins over
that config. This is the same variable set and credentials hybrid's
`app_environment` supplies, addressed by service name instead of
published loopback port, including its S3 credentials (`minioadmin` and
metadata lookup disabled, the same values the vault generator stores).
The S3 public URL is the declared gateway name in this rendered set, the
baseline the guest wrapper starts from. `scripts/dev/guest-oxide.sh` replaces
it inside the guest with the checkout's effective origin, read from the
read-only `effigy container [<name>] hosts --json` (Effigy#1340, which
resolves inside the guest and reads the masked host state for inspection
only). A linked worktree's browser-facing presigned and public object URLs
therefore use the scoped name. Effigy exports effective public URLs only to
host-process dependents otherwise, and the guest-readable workspace context is
Effigy's private wire schema, which the bundle does not parse. An Effigy
without the command keeps the declared name and logs a warning. Session-level task env does
not reach the panes (Effigy folds env into the rendered pane tasks, not
the session), which is why the env sits on the guest tasks. A consumer
session override that replaces the API/jobs panes with its own tasks
bypasses these guest tasks and supplies its own service env there.

The Rust panes take Oxide from the bundle's pin, not from the image or the
host: `scripts/dev/guest-oxide.sh` verifies the release archive against its
published SHA-256 sums and provisions
`${XDG_CACHE_HOME:-$HOME/.cache}/underlay/oxide/<version>/<target>` in the
guest. The pin is v0.9.8. Oxide creates its default build pool on the first
leased command at `$XDG_CACHE_HOME/oxide/build-pool` (or
`~/.cache/oxide/build-pool`); the bundle leaves `OXIDE_POOL` unset, so that
path must be writable and on a filesystem with at least 20 GiB free. A cold
workspace's first API build outlasts the session's default 60s health window
(409s on the 2026-12-13 proof), so the session's default readiness wait is
short for a fresh guest.

### Release modes

Operator ruling (2026-10-19): two release twins test the Svelte front and
admin without the Vite dev server in the request path. The Rust API and jobs
run as in their dev twins.

- `hybrid-release` (`dev:hybrid:release`): `hybrid` with front and admin
  served by `scripts/dev/release-server.mjs`. It shares the container
  profile's data through `data_from` and the same hostnames, so `up` of any
  one of `stack`, `hybrid` and `hybrid-release` hands over from the others.
  `dev:hybrid:release` is the TUI (quitting stops the profile);
  `dev:hybrid:release:up`, `:status`, `:logs` and `:down` operate it detached.
- `dev:container:release`: the container session with front and admin running
  the release server inside the workspace container on the usual ports. Guest
  tasks resolve the script from the materialized Git or OCI bundle. UI setup
  runs in the guest so it hydrates the container's dependency volumes.

The container API and jobs panes provision a checksum-verified Linux Oxide
binary and initialize the API workspace toolchain under a shared lock. They
release the lock before starting the workloads. Container sessions wait for
readiness with Effigy's default timeout: the session sets `health_wait` but no
explicit `health_wait_timeout_secs`, because bundle task fields merge key by key
into a consumer override and an inherited timeout would strand a consumer that
turns the wait off with a bare `health_wait = false` (Effigy refuses the pair).
A consumer that needs a non-default window sets both fields explicitly together.
Hybrid panes use the host toolchain.

The release server runs Vite's full app builder in watch mode. Container
release builds poll source files so edits on the host reach the guest watcher.
Hybrid release keeps the consumer’s watcher settings. The server waits for
the adapter output to settle, then serves it with no Vite
middleware, no HMR and no dev-mode SSR. adapter-static apps are served from
`build/` with the app's SPA fallback and immutable caching for
`/_app/immutable/`. adapter-node apps run `build/index.js` as a child behind
the server and restart after each rebuild; the child trusts the gateway's
`X-Forwarded-Host` and `X-Forwarded-Proto` (or `ORIGIN` on the host), so form
actions keep production CSRF checks. A save rebuilds the production bundle;
refresh the browser to see it. A failed rebuild keeps serving the previous
build. The first build makes readiness slower than Vite, so release listeners
allow 900s.

### Admission

Operator ruling, 2026-10-15: profiles run on the operator's installed Effigy,
built from Effigy `main` with `effigy bootstrap:local`. There is no pinned
source or binary-checksum gate. That ruling's dated minimum (`e91cd4c`,
2026-10-15) covered managed listener routes to the shared gateway (#283),
nerdctl compose bindings (#282) and root-owned gateway verification of user
listeners (#285); it is qualification evidence, not the current admission
test. This replaced the earlier exact-source admission.

Container release depends on Effigy's private-gateway readiness probes and
managed exec cleanup for stack handover. The bundle's version floor and
compatibility tags follow the [release contract](release.md).

### What the bundle does and does not own

Effigy scopes hostnames, ports and loopback aliases per checkout, reserves
listener ports, supervises the listeners, proves readiness before publishing
routes, and tears down. The bundle adds no supervisor, allocator, startup
timer or cleanup of its own.

`scripts/dev/profile_env.py` reads `effigy container <name> hosts --json` and
`status --json` and sets the variables Underlay apps read: `CORS_ORIGINS`,
`COOKIE_DOMAIN`, `DATABASE_URL`, `SMTP_HOST` and `SMTP_PORT`, plus
`EFFIGY_PROFILE_S3_ENDPOINT` and the `EFFIGY_PROFILE_*_PUBLIC_URL` values the
Vite adapter needs. It also sets `NODE_EXTRA_CA_CERTS`
to the gateway's CA (the private gateway's `ca/rootCA.pem`, else mkcert's
root) unless already set, so host Node/Bun servers can call their API through
the gateway; the workspace image installs that CA for container apps. Public names come from the
effective host map; service connections use the published loopback ports, so
host processes need no gateway DNS. The main container declares
`dns.base_domain = inputs.host`. The `hybrid` and `hybrid-release` profiles
declare that same checkout domain, while `test` declares `test.<inputs.host>`.
These are the intended checkout/profile domains even when a service route is
listed first or uses a custom route label. Effigy's host report uses the
explicit base domain for `base_domain`, `cookie_domain`, `relying_party_id` and
TCP service aliases; route domains remain independent publication names.

The API and jobs worker run through the `profile:api` and `profile:jobs`
tasks, which invoke `profiles.api_task` and `profiles.jobs_task` (default
`<api catalog>/api` and `/jobs`). Those selectors must run on the host; a
consumer whose API catalog defaults into a workspace container names
host-only tasks there instead. The API host process execs `effigy profile:api`
unchanged, so the task inherits Effigy's reserved `HOST`/`PORT` and binds it;
no bundle adapter sits between the supervisor and the app. The profile tasks
request vault secrets: host processes carry none of their own, and task
secrets do not reach composed child tasks.

### Consumer adoption limits

- Object-store settings are app-prefixed (Reference: `ACME_S3_*`), so the
  bundle only exports `EFFIGY_PROFILE_S3_ENDPOINT` and
  `EFFIGY_PROFILE_S3_PUBLIC_URL`. Until an app maps those onto its own
  settings, its S3 client cannot reach the profile store from the host
  (Reference logs a non-fatal bucket reconcile warning).
- Container mode's S3 public URL is the checkout's effective origin: in a
  linked worktree, browser-facing presigned and public object URLs use the
  scoped name, read from the guest's `effigy container hosts --json`.
  Server-side calls use `http://silo:9000` and are unaffected. An Effigy that
  predates effigy#1340 keeps the declared `s3.<host>` name and logs a warning.
  The bundle does not parse Effigy's private workspace-context schema.
- Container front and admin wrappers export the checkout's effective app
  hostnames as the comma-separated `EFFIGY_PROFILE_ALLOWED_HOSTS` bundle
  contract. Consumer dev-server configs must read this variable and add its
  hostnames to their allowed-host list alongside the declared names. The
  wrapper reads the effective names from `effigy container hosts --json`; when
  that map is unavailable, the pane keeps its declared-host behavior and logs
  a warning. Underlay Reference's front and admin Vite configs consume this
  contract.
- Reference's config discovery looks only in `./config` and `../config`, so
  its monorepo API falls back to code defaults in both container and hybrid
  mode; the supplied environment covers the runtime-critical values.
- WebAuthn relying-party settings are not set.
- Run `dev` or `dev:hybrid` in a checkout, not both: they claim the same app
  hostnames, and the gateway refuses the second.
- SvelteKit sees HTTP behind the HTTPS gateway exactly as in container mode.
  The public-origin hook stays a consumer opt-in.

## Reference pilot assurance and limits

### Reference proof, 2026-10-15

A disposable, ephemeral-scoped Reference clone assembled this branch with
`profiles.enabled = true` on Effigy `c773090` (both Effigy fixes), against a
private gateway because the operator's root-owned shared gateway refuses
headless identity checks. `dev:hybrid` brought API, front and admin to ready
on `*.acme-w<key>.test`; CA-verified HTTPS returned 200 on all three, the API
granted CORS to the front origin and refused a foreign one, the front's HMR
WebSocket upgraded with 101, the S3 route answered, and `dev:hybrid:down`
withdrew every route and stopped every process and container. `dev:test`
reset, started `test.*`, bootstrapped its bucket, ran `acme-api/check`,
exited 0 and left no containers.

The same clone then ran `dev:hybrid` on the operator's root-owned shared
gateway with Effigy `e91cd4c`. Through system DNS, system-trusted TLS and port
443, api, front, admin and s3 returned 200; CORS and HMR (client port 443,
upgrade 101) behaved as above; `dev:hybrid:down` withdrew every managed route.

### Published Silo qualification ruling

The operator selected PGSTY Silo as the first published-image candidate for
the disposable Reference pilot on 2026-10-10 (owning ruling on main `92e687a`). Qualification uses release and
digest pins for the server and its maintained client, rather than requiring
local MinIO image builds. Silo is a downstream MinIO fork; it must be reported
as Silo, not as an unchanged upstream MinIO artifact.

Prove image provenance and architecture, service readiness, bucket bootstrap,
CORS, signed uploads and downloads, deletion, and owned cleanup with fresh
fixture data. Check the bundled client and health command explicitly; matching
S3 APIs do not establish identical executable or administration behavior.
Published-image qualification does not certify the unavailable upstream image.

### Silo default

Operator ruling, 2026-10-13: Silo replaces MinIO as the bundle's default
object store. Ruling, 2026-10-15: local development object data is disposable.

The shared catalog owns the `silo` service (catalog pack 1.2.0). The bundle
runs it as the Compose service `silo` (operator ruling, 2026-10-21: Silo
replaces MinIO by name too). Apps reach it through `s3.<host>`, or
`http://silo:9000` inside the stack; the console is `silo.<host>`, and
`silo:reconcile` re-applies the bucket and CORS setup. The rename moved the
data volume to `<project>-silo-data`; the old `-minio-data` volume is not
migrated, because local object data is disposable. The catalog's default
credentials (`minioadmin`) and Silo's `/minio/health/*` API paths are Silo's
own and keep their names. Report the store as Silo. Bucket and CORS bootstrap
run `mc` inside the server container; no client sidecar is needed.

### Published artifact and runtime evidence

Fixture-only catalog overrides use:

- Server `docker.io/pgsty/silo:RELEASE.2026-09-16T00-00-00Z@sha256:635197cb9f36d01bee221d34d1c7d7960f6a95c48b0b6c01d99cd13bdae51a46`.
- Client `docker.io/pgsty/mc:RELEASE.2026-09-16T00-00-00Z@sha256:cfc83108c3abb371f8fb84d99c1fdc88f8c237e022409b0081fb7c0a3be634dd`.

The artifact verifier checks both Linux platforms, selected child/config and
attestation content hashes, OCI entrypoints and release/source metadata.
Server source is `pgsty/silo` commit
`2a4d51406b7ed87af5fe6fe0f801f3290f96eb3c`; client source is `pgsty/mc` commit
`e952aa78f10a2b77dd525a2b7e3143bcda0cd377`. Matching published in-toto provenance
is available. This verification does not authenticate a publisher signature;
OCI SBOM availability is recorded separately per image/platform. The exact
Silo release also publishes Linux SPDX 2.3 SBOMs and Sigstore checksum/provenance
assets. The artifact proof verifies the release SBOM content digests and the
arm64 executable checksum against the pulled image; it does not verify the
Sigstore signatures or treat an archive SBOM as a complete OCI-image SBOM.
The MC release has no separate assurance assets in the inspected release.
Private arm64 pulls and executable version checks match those releases/commits. The server
provides `silo`, `mc` and `mcli`; the standalone client entrypoint is `mc`.
The extracted catalog retains its `server` command and `mc ready local`
contract. No shared catalog or published image is changed.

The focused storage selector prepares fresh owned Postgres/Mailpit/Silo and
actual Reference API/front/admin. It applies an explicit fixture-only Rust
S3Config override: host operations use the actual loopback service endpoint,
while presigning and public URLs use the registered private HTTPS route/port.
Reference's unconfigured development branch still hardcodes `s3.acme.test`;
this adapter patch is qualification code, not a delivered consumer default.
The service protocol proofs establish server HTTP readiness and `mc ready local`, owned
bucket bootstrap/removal, exact front/admin browser-origin controls, signed
object PUT/GET/DELETE (200/200/204), and rejected incorrect credentials (403).
A foreign-origin preflight returns 204 without a CORS grant. Actual front/admin
origin and HMR probes also pass with this service override.

The covering Reference storage proof (since retired with the harness) passed the actual
Reference application path through the CA-verified private gateway:
registration and login (200), media creation (201), upload initiation (200),
presigned PUT to the registered HTTPS Silo authority (200), finalisation (200,
state `ready`), and signed GET/DELETE (200/204). Retrieved bytes matched the
uploaded bytes. The selector exited 0 and verified owned cleanup. Tokens,
credentials, response bodies and presigned queries are not included in protocol
receipts. This proves the disposable fixture integration, without certifying
consumer profile rollout or unchanged published defaults.

An earlier covering execution exited 1 during `POST /v1/auth/register` when its
CA-verified `GatewayHTTPSConnection` timed out reading the response with an
eight-second socket timeout. That execution did not reach the media path and
verified cleanup. Its retained receipt does not establish whether registration
committed or which API/gateway phase caused the delay. The later passing
execution used a fresh fixture account; it does not explain the earlier timeout
or establish a runtime fix or repeatability guarantee. No Silo or Effigy
capability failure is inferred from the historical timeout.

The storage probe attempts to register a fresh fixture account and grants it
admin only after successful registration in the private database. It does not
use operator or seed credentials.
Exact supported host/container down, recorded process/socket/route absence,
retirement, zero environment/route inventory and private profile purge all
settle before `cleanup_verified = true`. Failed fixture preparations remain
retained separately; their subsequent corrections are not core runtime gap
claims.

Container-only assembly/build/start passed with the published Silo override,
preserving `workspace-rust-bun`, default 41001/41002/41003 inputs and
`sources.siblings = false`. The original published `minio/minio` pull remains
unavailable in gathered evidence (`insufficient_scope`). This candidate does
not repair it or certify unchanged published defaults. A shared catalog image,
client/health/bootstrap change and any consumer migration require separate
owner work after independent qualification review. Acowtancy was outside this
evidence; no live volumes or migration were exercised.

Cleanup stops/reconciles each exact host/container scope and verifies recorded
process identities, socket closure and route withdrawal while the runtime
profile exists. Worktree retire removes their scope records; the main
checkout returns an empty idempotent `scope = null` receipt, which is accepted
only after independent exact-scope reconciliation. Retirement alone is never
host cleanup evidence. After zero runtime environments/routes are confirmed,
the private gateway stops and the run-owned profile purges with `exists =
false`. Interrupted readiness diagnostics remain retained even after ownership
fields clear. Earlier uncertain records/residue are not reclaimed by these
proofs; the cause of the historical unavailable Reference generation remains
unestablished.

Local assurance is macOS host plus Linux containers. It does not establish a
local Linux Reference host proof or dedicated grace-to-SIGKILL end-to-end
coverage. Review/CI and any consumer migration remain separate gates.

## Qualification selectors

The bundle keeps `proof:dev-profiles:public-origin` (helper security, opt-out,
hook chaining and request/body preservation tests with bounded runner
lifetime) and `test:profiles` (profile environment mapping, the native
`HOST`/`PORT` exec seam through a fake nested selector, and release-server
units, the `dev` flag handling, the one-teardown-owner lifecycle (both
arrival orders behind a held `down`, detached ownership, concurrent-stop
election, owner loss including a wrapper killed mid-`down` whose published
outcome a takeover propagates without a second `down`, replacement runs
(attached and detached), stale records, unverifiable records, publication
failure seen by joiners and teardown-failure propagation) and the
fresh-test-storage cycle).
`proof:bootstrap-sources` renders all three profiles and asserts the
API host process is the unchanged nested selector with its owning task,
secrets, environment and declared readiness/route, and no second Python
process or startup timer. The private-Effigy qualification harness
(`proof:dev-profiles`, `:reference`, `:reference-runtime`,
`:lifecycle-contract-tests`, `:reference-container`, `:silo-contract-tests`,
`:silo-artifacts`, `:reference-storage`) was retired on 2026-10-23 (operator
ruling 2026-10-21: no Python needed): it pinned an older private Effigy build
and patched Reference source that has since moved. The evidence above is what
it recorded. Consumer qualification now runs against installed Effigy builds
on disposable clones; see the v0.15 qualification lane in Queue.

