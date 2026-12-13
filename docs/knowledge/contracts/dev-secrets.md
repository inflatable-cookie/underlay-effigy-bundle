# Dev secrets contract

Owns the local dev secret generation hook: `[secrets.vault].generate`, the
`secrets.generate_extra` input and the internal `secrets:generate-extra` task.
The shared secret keys are declared in `export.toml`; usage is in the
[README](../../../README.md#bundle-owned-secrets).

## Hook chain

- Effigy runs `[secrets.vault].generate` from `effigy secrets init`, and from a
  `secrets = "required"` task when the local vault is missing or incomplete.
- The bundle hook is `scripts/generate-dev-secrets.rhai`, a single rhai step on
  the host. It stores each generated key that is missing; existing values stay.
- Neither entry point forwards arguments to the hook: `effigy secrets init`
  takes no extra flags, and a required task never passes its own arguments
  down. The hook therefore always runs without `--force`.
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

## Effigy request: per-container secret target scoping

Effigy's secret targets name consumer kinds (`tasks`, `containers`, `rhai`,
`deploy`, `artifacts`). They do not name containers or services. A `required`
key with the `containers` target therefore gates every `container up`, including
the auto-start behind DB-backed selectors, so a stack that needs only backing
services cannot start unattended.

The request to Effigy is to scope `containers`-target secrets to named
containers or services, so a required app-process key does not gate a
backing-only `container up`. The planner routes it. Until Effigy ships it, this
bundle changes no targets. The bundle's own app-process keys are optional, so
the bundle does not block by default. A consumer that makes them `required`
still gates every `container up`.
