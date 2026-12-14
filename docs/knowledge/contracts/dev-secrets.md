# Dev secrets contract

Owns the local dev secret generation hook: `[secrets.vault].generate`, the
`secrets.generate_extra` input and the internal `secrets:generate-extra` task.
The shared secret keys are declared in `export.toml`; usage is in the
[README](../../../README.md#bundle-owned-secrets).

## Hook chain

- Effigy runs `[secrets.vault].generate` from `effigy secrets init`, and from a
  `secrets = "required"` task when the local vault is missing or incomplete.
- Bootstrap uses `secrets init --if-missing`: it creates a missing vault, does
  nothing when a valid vault exists, and fails closed for an unreadable or
  corrupt vault. Published Effigy v0.18.3 rejects the flag as an unknown
  argument (exit 2); the bundle requires Effigy v0.19.0, the first published
  release with the flag. A floating bundle source on Effigy v0.18.3 selects
  the `v0.18.3` compatibility tag until upgrade.
- The bundle hook is `scripts/generate-dev-secrets.rhai`, a single rhai step on
  the host. It stores each generated key that is missing; existing values stay.
- Neither entry point forwards arguments to the hook: `effigy secrets init`
  does not pass its CLI flags to the hook, and a required task never passes its
  own arguments down. The hook therefore always runs without `--force`.
- After storing its keys, the bundle generator calls the
  `secrets:generate-extra` task (`task::run`) with its own `args`, so flags
  reach the consumer's extra script as `args` there too.
- `secrets:generate-extra` is `run = "true"` unless `secrets.generate_extra`
  names a Rhai script. The path is relative to the consumer repo.
- The on-demand `secrets:generate-dev-bundle` task runs the same script as the
  hook, so task arguments reach it: `effigy secrets:generate-dev-bundle`
  refills missing keys, and `effigy secrets:generate-dev-bundle --force`
  rotates the bundle keys and the consumer extra keys together. The `-bundle`
  suffix is deliberate: a consumer `secrets:generate-dev` selector shadows a
  bundle task of the same name, so a consumer that owns that selector keeps it
  as a wrapper — a rhai step running
  `task::run("secrets:generate-dev-bundle", args)` — that forwards its own
  arguments instead of forking the generator script. The wrapper stays
  in-process on purpose: a shell `effigy ...` step spawns a subprocess without
  the vault passphrase, while `task::run` shares the vault context. That
  wrapper is the supported full chain for a consumer selector.

The hook stays one rhai step on purpose. `[manifest] extend = ["secrets"]`
merges a consumer's `generate` table with the bundle's by key, not by executor
group. A bundle default of a different executor kind (for example `task`) would
leave two executors beside a consumer's `rhai` and fail. Keep the default
`rhai` unless that merge changes.

## Extra generator

- It writes only keys declared under `[secrets.keys]` with the `rhai` target,
  because `secrets::set_many` writes rhai-targeted names only.
- It runs after the bundle keys are stored, so it can read them with
  `secrets::has` and `secrets::get`.
- It should check `secrets::has` before writing, as the bundle generator does,
  so re-running the hook keeps existing values. It should also honour
  `--force` in its own `args` by rotating its keys, so a forced rotation
  reaches the consumer keys: the bundle forwards its arguments, it cannot
  rotate for the consumer.
- A missing script fails the hook. The bundle keys stored before the failing
  step remain in the vault. Fix the path, set any missing extra keys with
  `effigy secrets set <name>`, and remove the local vault only when nothing else
  is stored in it.

## Replacing the hook

A consumer that sets `[secrets.vault].generate` to its own `rhai` step replaces
the bundle generator. The override wins outright: the bundle generator is not
run, and nothing runs `secrets:generate-extra`. A consumer with an override
that also sets `secrets.generate_extra` therefore gets a silently inert input.
Effigy prints no warning for it. Existing consumers that replaced the hook keep
working unchanged. A consumer that wants the bundle keys and its own extra keys
drops the override and sets `secrets.generate_extra` instead.

## Verification

`effigy proof:secrets-generate` runs `scripts/secrets_generate_test.py` against
throwaway fixtures: the default chain, the extra generator, the required-task
path, a consumer override, a missing extra script, the lone-half refusals and
forced rotations (each rotated JWT pair is proved matched by comparing the
public key carried in the private blob), argument delivery to the extra
script, the `secrets:generate-dev-bundle` full chain with and without
`--force`, and the same chain through a colliding consumer `secrets:generate-dev`
wrapper. It uses a throwaway passphrase and starts no container.

## JWT pair rule

The `auth_jwt_private_key` and `auth_jwt_public_key` halves always come from
one `random::jwt_env_keys()` call: on `--force`, or when both are missing.
When both exist and `--force` is absent, neither is touched. When exactly one
half exists and `--force` is absent, the script throws before any write
(naming the missing half and pointing at `--force`), because generating the
other half alone would leave a mismatched pair. Either lone half with
`--force` rotates both halves to a fresh matched pair.

## Targets: app secrets ride the session's task delivery

Every key this bundle declares is an app-process key. Nothing in the dev stack
reads it: the object store (Silo) uses its fixed `minioadmin` credentials, the
bucket/CORS bootstrap script reads no vault key, Mailpit accepts unauthenticated
mail, and the workspace container's entrypoint runs `sleep infinity`. The keys
are therefore declared with the targets that actually reach their consumer:

| Keys | Targets |
| --- | --- |
| `auth_jwt_private_key`, `auth_jwt_public_key`, `auth_oauth_secret_key`, `encryption_key`, `ai_router_api_key` | `tasks`, `rhai` |
| `aws_access_key_id`, `aws_secret_access_key` | `tasks`, `artifacts`, `rhai` |
| `smtp_password`, `auth_google_client_secret` | `tasks` |

None of them carries `containers`. `tasks` is what delivers an app secret: the
managed dev session injects a task's targeted secrets into that task's process,
so `dev:container` and `dev:container:release` (including the nested
`guest-oxide.sh` build and the API/jobs children) hand every app key to the API
and jobs processes. The container's PID 1 and the backing services never see
them, which is the intent: no backing service reads an app secret.

Two consequences an operator sees:

- A required app key no longer gates a backing-only start. A locked vault, or a
  lone JWT half, still refuses a `secrets = "required"` session before it
  starts, but `effigy container up --detach` and the DB auto-start behind a
  DB-backed selector run unattended.
- The hybrid profiles are unchanged: their API, jobs, front and admin host
  processes run through `profile:api`/`profile:jobs` and the listener commands,
  which are ordinary tasks, so they keep receiving the same keys.

A consumer `[secrets.keys.<name>]` override keeps its own targets. The bundle
declares only the shared Underlay runtime contract, so a consumer that also
needs one of these keys in a container entrypoint adds `containers` to its own
declaration. Dropping it there is the consumer's call, not the bundle's.

## Retargeting a running stack

A running stack keeps the `runtime.env`/`runtime.json` files it was started
with. Retargeting the bundle while it runs can leave those old files mounted,
so an app process keeps seeing a key the new targets no longer name. Effigy
#1332 and later refuses that reapply and tells you to stop the stack first; the
published 0.18.3 does not, so a consumer moving to these targets stops the
stack before `effigy bundle sync` — see
[Refreshing the locked bundle](../../../README.md#refreshing-the-locked-bundle)
for the step.
