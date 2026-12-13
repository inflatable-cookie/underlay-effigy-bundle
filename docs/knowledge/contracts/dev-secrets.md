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
- After storing its keys, the bundle generator calls the
  `secrets:generate-extra` task (`task::run`).
- `secrets:generate-extra` is `run = "true"` unless `secrets.generate_extra`
  names a Rhai script. The path is relative to the consumer repo.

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
  so re-running the hook keeps existing values.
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
path, a consumer override and a missing extra script. It uses a throwaway
passphrase and starts no container.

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
