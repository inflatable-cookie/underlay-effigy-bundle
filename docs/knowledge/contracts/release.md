# Release

Consumers track the default branch by Git URL. Merging to `main` releases the
bundle to consumers running a compatible Effigy version.

## Consumer ref policy

Consumers retain `main` tracking. The operator's ruling on 2026-10-10 is:
"Retain main tracking; revisit on concrete hold-back, regression or
reproducibility need."

Recheck this policy when a consumer needs to hold a known-good bundle while
another upgrades, a `main` update causes a consumer regression, or reconstructing
a CI or development environment requires an exact bundle commit. The reporting
consumer's planner and the bundle owner collect the concrete evidence.

With Effigy v0.16.0 and later, a floating Git source falls back to the newest
compatible tag when the default branch's Effigy version bounds exclude the
running binary. Upgrading Effigy re-evaluates the branch. Explicit Git tags
and revisions keep their pins and report incompatible version bounds as errors.

The current bundle requires Effigy v0.19.0 for `secrets init --if-missing` and
managed hybrid workspaces that share data with the container profile and run
their workloads on the host. Effigy v0.18.3 falls back to the `v0.18.3` bundle
tag, the last compatible bundle for that version. Effigy v0.17.0 through
v0.18.2 fall back to the `v0.17.0` tag; Effigy v0.16.0 falls back to the
`v0.16.0` tag. Effigy v0.15.x and older report an upgrade error when loading
the floating bundle.

Immutable commit-pin adoption requires separate planning: prove update and
rollback in disposable consumer fixtures, inspect current consumer refs and
affected child catalogs, and establish upgrade ownership before consumer changes.
The ruling preserves the shared rollback below.

## Steps

1. Give new inputs safe defaults. When a change requires newer Effigy, raise
   `minimum_effigy_version` in `export.toml` and publish an immutable version tag
   on the previous compatible bundle commit before advancing `main`.
2. Before merging, assemble it from a consumer: point a consumer checkout's
   `[bundle]` at the branch, run its container build and plan (for example
   `effigy container up`), and confirm that the stack starts and the default
   inputs behave as before. For a changed version floor, verify that the
   previous published Effigy selects the baseline tag and the new published
   Effigy selects the candidate on a floating ref.
3. Update `README.md` for any new or changed input.
4. Merge to `main`. Tell the consuming repositories' planners when the change
   needs action from them, such as an image rebuild.

## Verify

- A consumer on default inputs sees no change, except the behaviour changes the
  README lists under "Default behaviour changes"; add to that list whenever a
  release alters a default.
- With `checks.parallel = true`, root `qa` runs sibling, docs and API checks
  once and invokes each configured JavaScript package's `qa` selector once in
  parallel. Each package selector owns its `validate` and package QA-only
  checks. With the option omitted or false, root `qa` keeps its existing
  `health` plus `validate` composition for consumers without package `qa`
  selectors.
- A consumer opting into a new input sees the documented effect.
- A consumer with `sources.siblings = false` resolves bundle tasks without
  sibling catalogs or checkout paths.
- A consumer with `sources.siblings = true` gets `[sources.underlay]` and
  `[sources.poodle]` pinned to `sources.underlay_rev` and
  `sources.poodle_rev`. `effigy bootstrap --plan` shows both with their
  observed state, and the setup selectors resolve to ordinary tasks.

## Roll back

Revert the merge on `main`. Consumers tracking the branch pick up the revert
when Effigy refreshes their bundle. Keep published compatibility tags fixed.
Anything a consumer rebuilt, such as a workspace image, may need rebuilding
again.

A pin change rolls back the same way. A sibling checkout that a rolled-forward
pin moved is never reset by the revert: bootstrap reports it as drift, and the
consumer moves it deliberately.
