#!/usr/bin/env python3.11
"""Render and plan regression for the bootstrap setup and pinned sources.

Each scenario writes a nonsecret consumer fixture into a fresh mktemp root and
points `[bundle].base` at this checkout. Most read Effigy's `config --inspect`
and `bootstrap --plan` surfaces. One runs `bootstrap --no-start` twice with a
throwaway passphrase to prove a missing vault is created and a valid vault is
preserved. Nothing is fetched, acquired, installed or started. The one
`deps:prepare` execution uses a fixture with no package manifests, so it only
proves the rhai helper compiles and dispatches. These tests need Effigy 0.19.0
or later on PATH and fail with the bundle's version-floor refusal otherwise.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "dev"))
import profile_env  # noqa: E402

BUNDLE = Path(__file__).resolve().parents[1]
EFFIGY = os.environ.get("EFFIGY_BIN", "effigy")

UNDERLAY_PIN = "54975f3d87684c84ad1e9b99ec9577db4df7c675"
POODLE_PIN = "3fff871e6b21a0abdd08f766cd02a440d8871f91"
LONGHORN_PIN = "64371e89b3f243cc00b40723b09427058de24b3a"
OTHER_PIN = "1111111111111111111111111111111111111111"

DEFAULT_SETUP = ["secrets init --if-missing", "container up --detach", "silo:reconcile", "deps:prepare"]
JS_ROOT_SETUP = ["secrets init --if-missing", "container up --detach", "silo:reconcile", "workspace:js:prepare"]
NO_DEPS_SETUP = ["secrets init --if-missing", "container up --detach", "silo:reconcile"]
RETIRED = ("bootstrap.children", "deps sync", "db-seed", "submodules")
DEFAULT_DIRS = {"api": "app-api", "client": "app-client", "admin": "app-admin", "front": "app-front"}
ROLES = ("api", "client", "admin", "front", "ui", "docs")
BASE_INPUTS: dict[str, object] = {
    "host": "fixture.test",
    "workspace_subdir": "fixture",
    "databases": ["fixture"],
}


def toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(item) for item in value) + "]"
    return json.dumps(value)


def bundle_block(inputs: dict[str, object], bundle: Path) -> str:
    """Render `[bundle]` with dotted input keys as nested sub-tables."""
    lines = ["[bundle]", f'base = {{ type = "path", dir = {json.dumps(str(bundle))} }}']
    nested: dict[str, dict[str, object]] = {}
    for key, value in inputs.items():
        if "." in key:
            table, field = key.split(".", 1)
            nested.setdefault(table, {})[field] = value
        else:
            lines.append(f"{key} = {toml_value(value)}")
    for table, fields in nested.items():
        lines.append("")
        lines.append(f"[bundle.{table}]")
        lines.extend(f"{field} = {toml_value(value)}" for field, value in fields.items())
    return "\n".join(lines) + "\n"


def run_effigy(args: list[str], cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [EFFIGY, *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=180, check=False
    )


def envelope(args: list[str], cwd: Path) -> dict:
    proc = run_effigy(["--json", *args], cwd)
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as error:
        raise AssertionError(f"`effigy --json {' '.join(args)}` printed no JSON: {error}\n{proc.stderr}") from error
    payload["_exit"] = proc.returncode
    return payload


class Fixture:
    """One nonsecret consumer checkout with its member and sibling directories."""

    def __init__(self, root: Path, inputs: dict[str, object] | None = None, extra_toml: str = "",
                 bundle: Path = BUNDLE):
        self.root = root
        self.consumer = root / "consumer"
        self.consumer.mkdir()
        merged = dict(BASE_INPUTS)
        merged.update(inputs or {})
        self.inputs = merged
        for role in ROLES:
            path = merged.get(f"dirs.{role}") or DEFAULT_DIRS.get(role)
            if path:
                self.member(str(path), str(merged.get(f"catalogs.{role}") or path))
        self.member(str(merged.get("sources.underlay", "../underlay")), "underlay")
        self.member(str(merged.get("sources.poodle", "../poodle")), "poodle")
        (self.consumer / "effigy.toml").write_text(
            "[catalog]\nalias = \"fixture\"\n\n" + bundle_block(merged, bundle) + "\n" + extra_toml,
            encoding="utf-8",
        )

    def member(self, relative: str, alias: str) -> None:
        target = (self.consumer / relative).resolve()
        if not str(target).startswith(str(self.root.resolve())):
            raise AssertionError(f"fixture path escapes its mktemp root: {target}")
        target.mkdir(parents=True, exist_ok=True)
        (target / "effigy.toml").write_text(f"[catalog]\nalias = \"{alias}\"\n", encoding="utf-8")

    def effective(self) -> dict:
        payload = envelope(["--repo", str(self.consumer), "config", "--inspect"], self.consumer)
        if payload["_exit"] != 0 or not payload.get("ok"):
            raise AssertionError(f"config --inspect refused: {payload.get('error')}")
        return tomllib.loads(payload["result"]["effective_manifest"])

    def plan(self) -> dict:
        payload = envelope(["bootstrap", "--plan"], self.consumer)
        if payload["_exit"] != 0 or not payload.get("ok"):
            raise AssertionError(f"bootstrap --plan failed: {payload.get('error')}")
        return payload["result"]


class BootstrapSourcesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="bundle-fixture-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.count = 0

    def fixture(self, **kwargs) -> Fixture:
        self.count += 1
        root = self.tmp / f"case-{self.count}"
        root.mkdir()
        return Fixture(root, **kwargs)

    def test_maintenance_tasks_select_running_profile(self) -> None:
        # Run the real Rhai tasks while a PATH shim answers only their nested
        # status calls. The fixture has no containers, so execution beyond
        # selection fails harmlessly; stderr proves which target was selected.
        real_effigy = shutil.which(EFFIGY)
        self.assertIsNotNone(real_effigy)
        for task in ("silo:reconcile", "metrics:error-log", "smoke:error-logging"):
            cases = ((), ("stack", "hybrid")) if task == "smoke:error-logging" else (("stack",), ("hybrid",), ("hybrid-release",), (), ("stack", "hybrid"))
            for running in cases:
                with self.subTest(task=task, running=running):
                    fx = self.fixture(inputs={"profiles.enabled": True, "project_name": "fixture-dev"})
                    bindir = fx.root / "bin"
                    bindir.mkdir()
                    fake = bindir / "effigy"
                    fake.write_text("#!/usr/bin/env python3\nimport json, sys\nrunning = " + repr(running) + "\nname = sys.argv[-3]\nprint(json.dumps({'ok': True, 'result': {'services': [{'status': 'Up' if name in running else 'Exited'}]}}))\n")
                    fake.chmod(0o755)
                    env = {**os.environ, "PATH": str(bindir) + os.pathsep + os.environ["PATH"], "EFFIGY_PROFILE_REPO": str(fx.consumer)}
                    proc = subprocess.run([real_effigy, task], cwd=fx.consumer, env=env,
                                          capture_output=True, text=True, timeout=120)
                    output = proc.stdout + proc.stderr
                    if len(running) == 1:
                        self.assertIn("profile: using " + running[0], proc.stderr)
                        self.assertNotIn("profile: using ", proc.stdout)
                    elif not running:
                        self.assertIn("start one with `effigy dev`", output)
                    else:
                        self.assertIn("refusing to choose", output)
                    self.assertNotEqual(proc.returncode, 0, output)

    def test_maintenance_start_hint_matches_rendered_session(self) -> None:
        for inputs, expected in (({}, "dev"), ({"profiles.enabled": True}, "dev"),
                                 ({"profiles.enabled": True, "profiles.dev": "hybrid"}, "dev:container")):
            with self.subTest(inputs=inputs):
                fx = self.fixture(inputs=inputs)
                eff = fx.effective()
                for task in ("silo:reconcile", "metrics:error-log", "smoke:error-logging", "validate:error-reporting"):
                    env = eff["tasks"][task]["env"]
                    self.assertEqual(env["EFFIGY_PROFILE_STACK_START"], expected)
                    self.assertEqual(env["EFFIGY_PROFILE_DATABASE"], "fixture")
                self.assertIn(expected, eff["tasks"])

    def assert_no_retired(self, effective: dict) -> None:
        self.assertEqual(set(effective.get("bootstrap", {})) - {"setup", "start"}, set(), "retired bootstrap keys")
        text = json.dumps(effective)
        for word in RETIRED:
            self.assertNotIn(word, text, f"retired surface `{word}` in effective manifest")

    def assert_plan(self, fx: Fixture, setup: list[str]) -> dict:
        plan = fx.plan()
        self.assertIsNone(plan.get("manifest_unreadable"), plan.get("manifest_unreadable"))
        self.assertEqual(plan["plan"]["setup"], setup)
        self.assertEqual(plan["plan"]["start"], "dev")
        return plan

    def source(self, effective: dict, name: str) -> dict:
        self.assertIn(name, effective.get("sources", {}), f"[sources.{name}] missing")
        return effective["sources"][name]

    # 1. Default sibling-enabled flat layout.
    def test_default_siblings_pin_and_order(self) -> None:
        fx = self.fixture()
        eff = fx.effective()
        self.assertEqual(eff["bootstrap"]["setup"], DEFAULT_SETUP)
        self.assertEqual(eff["bootstrap"]["start"], "dev")
        self.assertEqual(self.source(eff, "underlay"), {
            "git": "git@github.com:inflatable-cookie/underlay.git",
            "rev": UNDERLAY_PIN,
            "path": "../underlay",
        })
        self.assertEqual(self.source(eff, "poodle")["rev"], POODLE_PIN)
        self.assertEqual(self.source(eff, "poodle")["path"], "../poodle")
        self.assertIn("deps:prepare", eff["tasks"])
        self.assert_no_retired(eff)
        plan = self.assert_plan(fx, DEFAULT_SETUP)
        self.assertEqual(sorted((s["name"], s["rev"]) for s in plan["plan"]["sources"]),
                         [("poodle", POODLE_PIN), ("underlay", UNDERLAY_PIN)])

    # 2. Explicit consumer setup replaces the bundle list; start is inherited.
    def test_consumer_setup_replaces_and_inherits_start(self) -> None:
        extra = (
            "\n[bootstrap]\nsetup = [\"secrets init --if-missing\", \"bootstrap:state\"]\n\n"
            "[sources.longhorn]\ngit = \"git@github.com:inflatable-cookie/longhorn.git\"\n"
            f"rev = \"{LONGHORN_PIN}\"\npath = \"../longhorn\"\n\n"
            "[tasks.\"bootstrap:state\"]\nrun = \"true\"\nrun_in = \"host\"\n"
        )
        fx = self.fixture(extra_toml=extra)
        (fx.root / "longhorn").mkdir()
        eff = fx.effective()
        self.assertEqual(eff["bootstrap"]["setup"], ["secrets init --if-missing", "bootstrap:state"])
        self.assertEqual(eff["bootstrap"]["start"], "dev")
        self.assertEqual(self.source(eff, "longhorn")["rev"], LONGHORN_PIN)
        self.assertEqual(self.source(eff, "underlay")["rev"], UNDERLAY_PIN)
        self.assert_no_retired(eff)
        plan = self.assert_plan(fx, ["secrets init --if-missing", "bootstrap:state"])
        self.assertEqual(len(plan["plan"]["setup"]), 2)

    # 3a. siblings=false, flat: no sibling source, catalog member or helper step.
    def test_siblings_off_flat_emits_no_sibling_surface(self) -> None:
        fx = self.fixture(inputs={"sources.siblings": False})
        eff = fx.effective()
        self.assertEqual(eff["bootstrap"]["setup"], NO_DEPS_SETUP)
        self.assertNotIn("sources", eff)
        self.assertNotIn("deps:prepare", eff["tasks"])
        self.assertNotIn("underlay", eff["catalog"]["members"])
        self.assertNotIn("poodle", eff["catalog"]["members"])
        self.assert_no_retired(eff)
        self.assertEqual(self.assert_plan(fx, NO_DEPS_SETUP)["plan"]["sources"], [])

    # 3b. Underlay Reference shape: js_root with siblings=false.
    def test_underlay_reference_shape(self) -> None:
        fx = self.fixture(inputs={
            "sources.siblings": False, "workspace.js_root": True,
            "profiles.enabled": True, "profiles.dev": "hybrid",
            "host": "acme.test", "workspace_subdir": "underlay-reference", "databases": ["acme"],
            "dirs.api": "apps/acme-api", "dirs.client": "packages/acme-client",
            "dirs.ui": "packages/acme-ui", "dirs.front": "apps/acme-front",
            "dirs.admin": "apps/acme-admin", "dirs.docs": "docs",
            "catalogs.api": "acme-api", "catalogs.client": "acme-client", "catalogs.ui": "acme-ui",
            "catalogs.front": "acme-front", "catalogs.admin": "acme-admin", "catalogs.docs": "acme-docs",
        })
        eff = fx.effective()
        self.assertEqual(eff["bootstrap"]["setup"], JS_ROOT_SETUP)
        self.assertNotIn("sources", eff)
        self.assertIn("workspace:js:prepare", eff["tasks"])
        self.assertNotIn("deps:prepare", eff["tasks"])
        self.assertEqual(eff["catalog"]["members"]["api"], "apps/acme-api")
        self.assert_no_retired(eff)
        self.assert_plan(fx, JS_ROOT_SETUP)

    def test_container_release_resolves_setup_and_bundle_assets_in_the_guest(self) -> None:
        fx = self.fixture(inputs={
            "profiles.enabled": True, "profiles.dev": "hybrid",
            "sources.siblings": False,
            "dirs.front": "apps/acme-front", "dirs.admin": "apps/acme-admin",
            "dirs.api": "apps/acme-api", "catalogs.api": "acme-api",
        })
        tasks = fx.effective()["tasks"]
        for pane in ("front", "admin"):
            setup = f"workspace:{pane}:prepare"
            serve = f"workspace:{pane}:release"
            self.assertEqual(tasks[setup]["run_in"], "either")
            self.assertEqual(tasks[serve]["run_in"], "either")
            self.assertIn("/scripts/dev/ui-setup.sh", tasks[setup]["run"])
            setup_run = run_effigy([setup], fx.consumer)
            self.assertEqual(setup_run.returncode, 0, setup_run.stdout + setup_run.stderr)
            self.assertIn(f"cd {{repo}}/apps/acme-{pane}", tasks[serve]["run"])
            self.assertIn("/scripts/dev/release-server.mjs", tasks[serve]["run"])
            self.assertNotIn(".effigy/cache/bundles", tasks[serve]["run"])
            release = next(entry for entry in tasks["dev:container:release"]["concurrent"] if entry["name"] == pane)
            self.assertEqual(release["run"], f"effigy {serve}")
            for profile in ("dev:container", "dev:container:release"):
                entry = next(entry for entry in tasks[profile]["concurrent"] if entry["name"] == pane)
                self.assertEqual(entry["setup"], [{"task": setup}])
                self.assertNotIn("effigy", json.dumps(entry["setup"]))
        for pane in ("api", "jobs"):
            selector = f"workspace:rust:{pane}"
            self.assertEqual(tasks[selector]["run_in"], "either")
            command = tasks[selector]["run"]
            self.assertIn("/scripts/dev/guest-oxide.sh", command)
            self.assertTrue(command.endswith(f' "apps/acme-api" "acme-api/{pane}"'), command)
            for profile in ("dev:container", "dev:container:release"):
                entry = next(entry for entry in tasks[profile]["concurrent"] if entry["name"] == pane)
                self.assertEqual(entry["run"], f"effigy {selector}")
        # The session waits for readiness but carries no explicit timeout: bundle
        # task fields merge key by key into a consumer override, so an inherited
        # `health_wait_timeout_secs` would strand a bare `health_wait = false`.
        for profile in ("dev:container", "dev:container:release"):
            self.assertTrue(tasks[profile]["health_wait"])
            self.assertNotIn("health_wait_timeout_secs", tasks[profile])

    # 3b3. Container-mode Rust workloads carry plain-service-name connection
    # settings, so a linked worktree (whose container DNS is scoped to its
    # own base domain) reaches Postgres, Mailpit and Silo by the names that
    # resolve in every checkout instead of the declared `<service>.<host>`
    # names that only resolve in the primary checkout. The rendered env
    # must equal profile_env.container_environment, the twin of the hybrid
    # profile's app_environment service subset, so the modes do not drift.
    # It renders with profiles disabled too: container mode is the default.
    def test_container_rust_workloads_carry_plain_service_env(self) -> None:
        cases = [
            ({}, profile_env.container_environment("fixture", "fixture-underlay-media", "https://s3.fixture.test")),
            ({"project_name": "acme-dev", "host": "acme.test", "databases": ["acme", "acme_test"]},
             profile_env.container_environment("acme", "acme-media", "https://s3.acme.test")),
            ({"host": "acme.test", "routes.s3": "blob"},
             profile_env.container_environment("fixture", "fixture-underlay-media", "https://blob.acme.test")),
        ]
        for inputs, expected in cases:
            tasks = self.fixture(inputs=inputs).effective()["tasks"]
            for workload in ("api", "jobs"):
                self.assertEqual(tasks[f"workspace:rust:{workload}"]["env"], expected, workload)
            for value in expected.values():
                self.assertNotIn("@postgres.", value)
                self.assertNotIn("@mailpit.", value)
                self.assertNotIn("//silo.", value)

    # 3b2. Acowtancy-shaped container override: the session sets only
    # `health_wait = false`, and the admin pane setup references the
    # consumer's host-only `workspace:js:prepare`. Bundle task fields merge
    # key by key into the override, so the bundle must not contribute a
    # dangling `health_wait_timeout_secs`. The guest-slot half is a documented
    # constraint, not a bundle fix: pane setups execute inside the container
    # (the runner routes the rendered setup through `container shell`), and a
    # sequence-run host-only task resolves to a nested `effigy` invocation
    # that the guest refuses live with ``runs on the host
    # (`run_in = "host"`)`` followed by ``admin` setup exited 1``.
    # Plan-time resolution passes, so the fixture pins the exact composition
    # and the plan result; the runtime routing proof is the live run. Host
    # preparation belongs in bootstrap setup and host tasks.
    ACOWTANCY_INPUTS = {
        "sources.siblings": False,
        "profiles.enabled": True, "profiles.dev": "hybrid",
        "host": "acowtancy.test", "workspace_subdir": "acowtancy",
        "databases": ["acowtancy", "acowtancy_test"],
        "dirs.api": "apps/farmyard", "dirs.front": "apps/cream",
        "dirs.admin": "apps/dairy", "dirs.ui": "packages/froyo",
        "dirs.client": "packages/cattle-grid",
        "catalogs.api": "farmyard", "catalogs.front": "cream",
        "catalogs.admin": "dairy", "catalogs.ui": "froyo",
        "catalogs.client": "cattle-grid",
    }
    ACOWTANCY_OVERRIDE = """
[tasks]
"dev:container" = { group = "Development", description = "Run development container", mode = "tui", container_lifecycle = true, gateway = true, health_wait = false, secrets = "required", concurrent = [
  { name = "front", task = "cream/dev", start = 6, tab = 1, after = ["environment"] },
  { name = "admin", task = "dairy/dev", setup = [{ task = "workspace:js:prepare" }], start = 5, tab = 2, after = ["environment"] },
  { name = "api", task = "farmyard/dev:api", start = 4, tab = 3, after = ["environment"] },
  { name = "jobs", task = "farmyard/dev:jobs", start = 3, tab = 4, after = ["environment"] },
  { role = "shell", service = "workspace", start = 2, tab = 5 },
  { role = "lifecycle", start = 1, tab = 6 },
] }

[tasks."workspace:js:prepare"]
group = "Operations"
description = "Prepare workspace js prepare"
run_in = "host"
lock = "js-workspace-install"
run = "cd {repo} && bun install --frozen-lockfile"
"""
    SESSION_STUBS = {
        "apps/cream": ("cream", ["dev"]),
        "apps/dairy": ("dairy", ["dev"]),
        "apps/farmyard": ("farmyard", ["dev:api", "dev:jobs"]),
    }

    def stub_session_tasks(self, fx: Fixture) -> None:
        for path, (alias, names) in self.SESSION_STUBS.items():
            body = "[catalog]\n" + f'alias = "{alias}"\n'
            for name in names:
                body += f'\n[tasks."{name}"]\nrun = "true"\nrun_in = "either"\n'
            (fx.consumer / path / "effigy.toml").write_text(body, encoding="utf-8")

    def plan_session(self, fx: Fixture, selector: str = "dev:container") -> dict:
        payload = envelope(["--plan", selector], fx.consumer)
        self.assertTrue(payload.get("ok"), f"effigy --plan {selector} refused: {payload.get('error')}")
        return payload["result"]

    def test_acowtancy_shaped_override_turns_off_health_wait_without_clearing_a_field(self) -> None:
        fx = self.fixture(inputs=self.ACOWTANCY_INPUTS, extra_toml=self.ACOWTANCY_OVERRIDE)
        self.stub_session_tasks(fx)
        task = fx.effective()["tasks"]["dev:container"]
        self.assertFalse(task["health_wait"])
        self.assertNotIn("health_wait_timeout_secs", task)
        self.plan_session(fx)

    def test_acowtancy_shaped_override_host_task_in_guest_slot_plans_but_needs_host_phase(self) -> None:
        fx = self.fixture(inputs=self.ACOWTANCY_INPUTS, extra_toml=self.ACOWTANCY_OVERRIDE)
        self.stub_session_tasks(fx)
        tasks = fx.effective()["tasks"]
        admin = next(entry for entry in tasks["dev:container"]["concurrent"] if entry.get("name") == "admin")
        # The consumer-owned slot is preserved verbatim: the bundle cannot
        # rewrite a wholesale-replaced entry. The reference resolves at plan
        # time, so the plan below stays green; live, the runner executes this
        # step inside the container and the nested invocation is refused.
        self.assertEqual(admin["setup"], [{"task": "workspace:js:prepare"}])
        self.assertEqual(tasks["workspace:js:prepare"]["run_in"], "host")
        self.plan_session(fx)

    def test_bundle_default_session_setups_stay_in_the_guest(self) -> None:
        fx = self.fixture(inputs=self.ACOWTANCY_INPUTS)
        self.stub_session_tasks(fx)
        tasks = fx.effective()["tasks"]
        for profile in ("dev:container", "dev:container:release"):
            for pane in ("front", "admin"):
                entry = next(entry for entry in tasks[profile]["concurrent"] if entry.get("name") == pane)
                self.assertEqual(entry["setup"], [{"task": f"workspace:{pane}:prepare"}])
                # The guest step must not shell out to `effigy`: the slot
                # executes inside the container, where a re-resolving selector
                # could divert to a host-only consumer override. Task refs
                # resolve once at plan time into the guest-safe command.
                self.assertNotIn("effigy", json.dumps(entry["setup"]))
                self.assertEqual(tasks[f"workspace:{pane}:prepare"]["run_in"], "either")
        self.plan_session(fx)

    def test_container_dev_panes_pass_the_declared_app_hosts_to_the_guest_wrapper(self) -> None:
        # The consumer dev-server config reads EFFIGY_PROFILE_ALLOWED_HOSTS and
        # adds these declared hosts plus the wrapper's effective scoped names.
        # The panes keep their consumer selector and their setup slot.
        fx = self.fixture(inputs=self.ACOWTANCY_INPUTS)
        self.stub_session_tasks(fx)
        tasks = fx.effective()["tasks"]
        for pane, selector in (("front", "cream/dev"), ("admin", "dairy/dev")):
            entry = next(entry for entry in tasks["dev:container"]["concurrent"] if entry.get("name") == pane)
            self.assertNotIn("task", entry, pane)
            self.assertIn("/scripts/dev/guest-ui-dev.sh", entry["run"], pane)
            self.assertIn(f'"{selector}"', entry["run"], pane)
            self.assertIn('"api.acowtancy.test" "acowtancy.test" "admin.acowtancy.test"', entry["run"], pane)
            self.assertEqual(entry["setup"], [{"task": f"workspace:{pane}:prepare"}])
        self.plan_session(fx)

    # 3c. All three host profiles run the API as the unchanged nested selector.
    # Effigy reserves the listener's loopback port and passes HOST/PORT, so the
    # rendered command keeps profile_env.py, the owning task, secrets and the
    # declared readiness/route, and adds no second Python process or timer.
    def test_profiles_render_native_api_listener(self) -> None:
        fx = self.fixture(inputs={
            "profiles.enabled": True,
            "profiles.api_task": "acme-api/api:host",
            "profiles.jobs_task": "acme-api/jobs:host",
            "host": "acme.test", "workspace_subdir": "acme", "databases": ["acme"],
        })
        eff = fx.effective()
        for container, host in (
            ("hybrid", "acme.test"),
            ("hybrid-release", "acme.test"),
            ("test", "test.acme.test"),
        ):
            host_processes = eff["containers"][container]["host_processes"]
            api = next(entry for entry in host_processes if entry["name"] == "api")
            self.assertTrue(
                api["run"].startswith('python3 "')
                and api["run"].endswith(f'/scripts/dev/profile_env.py" exec {container} -- effigy profile:api'),
                api["run"],
            )
            self.assertEqual(api["run"].count("python3"), 1)
            self.assertEqual(api["cwd"], ".")
            self.assertEqual(api["restart"], "on-failure")
            self.assertEqual(api["env"]["ENVIRONMENT"], "effigy")
            self.assertEqual(api["env"]["EFFIGY_PROFILE_DATABASE"], "acme")
            self.assertEqual(api["listener"]["bind"], "127.0.0.1:0")
            self.assertEqual(api["listener"]["readiness"]["path"], "/v1/health")
            self.assertEqual(api["listener"]["readiness"]["status"], 200)
            self.assertEqual(api["listener"]["readiness"]["timeout_secs"], 600)
            self.assertEqual(api["listener"]["route"]["domain"], f"api.{host}")
            self.assertTrue(api["listener"]["route"]["tls"])
            if container != "test":
                jobs = next(entry for entry in host_processes if entry["name"] == "jobs")
                self.assertTrue(
                    jobs["run"].startswith('python3 "')
                    and jobs["run"].endswith(f'/scripts/dev/profile_env.py" exec {container} -- effigy profile:jobs'),
                    jobs["run"],
                )
        # `hybrid:exec` picks its profile at run time and carries one
        # environment, so both hybrid profiles must declare the same one.
        exec_env = eff["tasks"]["hybrid:exec"]["env"]
        self.assertTrue(
            eff["tasks"]["hybrid:exec"]["run"].endswith('/scripts/dev/profile_env.py" hybrid-exec -- {args}')
        )
        for container in ("hybrid", "hybrid-release"):
            api = next(p for p in eff["containers"][container]["host_processes"] if p["name"] == "api")
            self.assertEqual(api["env"], {**exec_env, "ENVIRONMENT": "effigy"}, container)
        self.assertEqual(eff["tasks"]["profile:api"]["run"], "effigy acme-api/api:host")
        self.assertEqual(eff["tasks"]["profile:api"]["run_in"], "host")
        self.assertEqual(eff["tasks"]["profile:api"]["secrets"], "required")
        self.assertEqual(eff["tasks"]["profile:jobs"]["run"], "effigy acme-api/jobs:host")
        self.assert_no_retired(eff)

    # 3d. F-195 batch 1: Vite listeners start beside the API, the session tasks
    # forward their flags, and `dev:test` can run on Postgres alone.
    PROFILE_INPUTS = {
        "profiles.enabled": True, "profiles.dev": "hybrid", "profiles.test_task": "acme-api/test:db",
        "sources.siblings": False, "host": "acme.test", "workspace_subdir": "acme", "databases": ["acme", "acme_test"],
    }

    def test_vite_listeners_start_beside_the_api_but_jobs_and_release_keep_their_dependency(self) -> None:
        eff = self.fixture(inputs=self.PROFILE_INPUTS).effective()
        for container, front_depends in (("hybrid", None), ("test", None), ("hybrid-release", ["api"])):
            processes = {p["name"]: p for p in eff["containers"][container]["host_processes"]}
            for name in ("front", "admin"):
                self.assertEqual(processes[name].get("depends_on"), front_depends, f"{container}/{name}")
                self.assertEqual(processes[name]["listener"]["readiness"]["status"], 200)
            # The API stays a listener with its own readiness, so the stack is not
            # up until it answers.
            self.assertEqual(processes["api"]["listener"]["readiness"]["path"], "/v1/health")
        jobs = next(p for p in eff["containers"]["hybrid"]["host_processes"] if p["name"] == "jobs")
        self.assertEqual(jobs["depends_on"], ["api"])
        # Effigy holds every later entry behind a plain host process until its launch
        # settles, and jobs launches only once the API is ready, so jobs is declared
        # after every listener that should start beside the API.
        for container in ("hybrid", "hybrid-release"):
            names = [p["name"] for p in eff["containers"][container]["host_processes"]]
            self.assertEqual(names[0], "api", container)
            self.assertEqual(names[-1], "jobs", container)

    def test_sessions_bind_effigys_environment_and_one_host_bootstrap(self) -> None:
        for mode, selector in (("hybrid", "dev"), ("container", "dev:hybrid:session")):
            with self.subTest(mode=mode):
                fixture = self.fixture(inputs={**self.PROFILE_INPUTS, "profiles.dev": mode})
                eff = fixture.effective()
                tasks = eff["tasks"]
                system = eff["systems"]["dev"]
                self.assertNotIn("user", system)
                self.assertNotIn("home", system)
                workspaces = system["workspaces"]
                self.assertEqual(workspaces[system["default_workspace"]], {"user": "dev", "home": "/home/dev"})
                for name, container in ((selector, "hybrid"), ("dev:hybrid:release", "hybrid-release")):
                    task = tasks[name]
                    self.assertEqual(task["mode"], "tui")
                    self.assertTrue(task["container_lifecycle"])
                    self.assertEqual(workspaces[task["workspace"]], {"container": container, "working_dir": "/tmp"})
                    self.assertEqual(task["secrets"], "required")
                    (bootstrap,) = task["concurrent"]
                    self.assertEqual(bootstrap["run_in"], "host")
                    self.assertEqual(bootstrap["after"], ["environment"])
                    self.assertTrue(bootstrap["shutdown_on_exit"])
                    self.assertEqual(bootstrap["task"], f"profile:session:{container}")
                    self.assertEqual(tasks[bootstrap["task"]]["env"]["EFFIGY_PROFILE_DATABASE"], "acme")
                    plan = envelope(["--plan", name], fixture.consumer)
                    self.assertTrue(plan.get("ok"), plan.get("error"))
                    self.assertIn("EFFIGY_PROFILE_BUCKET=", plan["result"]["command"])
                    self.assertIn(f'profile_env.py" session {container}', plan["result"]["command"])
                self.assertTrue(tasks["dev:hybrid:down"]["run"].endswith(f"down hybrid --session {selector}"))
                self.assertTrue(tasks["dev:hybrid:release:down"]["run"].endswith(
                    "down hybrid-release --session dev:hybrid:release"
                ))
                self.assertNotIn("dev:hybrid:tui", tasks)
                if mode == "hybrid":
                    self.assertEqual(tasks["dev:down"]["run"], "exec effigy dev stop")
                    self.assertEqual(tasks["dev:hybrid:session"]["run"], "exec effigy dev {args}")

    def test_hybrid_workspace_names_preserve_a_custom_default_workspace(self) -> None:
        eff = self.fixture(inputs={
            **self.PROFILE_INPUTS, "system_name": "custom", "default_workspace": "hybrid",
        }).effective()
        system = eff["systems"]["custom"]
        self.assertEqual(system["default_workspace"], "hybrid")
        self.assertEqual(system["workspaces"]["hybrid"], {"user": "dev", "home": "/home/dev"})
        binding = system["workspaces"][eff["tasks"]["dev"]["workspace"]]
        self.assertEqual(binding["container"], "hybrid")

    def test_default_test_profile_is_unchanged_and_declares_no_database_only_container(self) -> None:
        eff = self.fixture(inputs=self.PROFILE_INPUTS).effective()
        self.assertNotIn("test-db", eff["containers"])
        run = eff["tasks"]["dev:test"]["run"]
        self.assertIn(' test test --task "acme-api/test:db" --timeout 900', run)
        self.assertNotIn("--database-only", run)
        self.assertEqual(eff["tasks"]["dev:test"]["env"]["EFFIGY_PROFILE_DATABASE"], "acme")
        test = eff["containers"]["test"]
        self.assertEqual(sorted(test["services"]), ["dbgate", "mailpit", "postgres", "silo"])
        self.assertEqual([p["name"] for p in test["host_processes"]], ["api", "front", "admin"])

    def test_postgres_only_test_profile_is_opt_in_and_owns_only_its_database(self) -> None:
        eff = self.fixture(inputs={
            **self.PROFILE_INPUTS, "profiles.test_services": "postgres", "profiles.test_database": "acme_test",
        }).effective()
        db = eff["containers"]["test-db"]
        self.assertEqual(list(db["services"]), ["postgres"])
        self.assertEqual(db["services"]["postgres"]["database"], "acme_test")
        self.assertEqual(db["services"]["postgres"]["databases"], ["acme", "acme_test"])
        self.assertNotIn("host_processes", db)
        self.assertEqual(db.get("dns", {}).get("routes", []), [])
        self.assertNotIn("data_from", db)  # its volumes are its own, so dev:test may wipe them
        self.assertTrue(db["project_name"].endswith("-test-db"))
        run = eff["tasks"]["dev:test"]["run"]
        self.assertIn(" test test-db --task ", run)
        self.assertTrue(run.endswith("--database-only'") or run.endswith("--database-only"), run)
        self.assertEqual(eff["tasks"]["dev:test"]["env"]["EFFIGY_PROFILE_DATABASE"], "acme_test")
        # Nothing else changes: the full profiles and the dev stack keep their shape.
        self.assertEqual([p["name"] for p in eff["containers"]["test"]["host_processes"]], ["api", "front", "admin"])
        self.assertEqual(eff["containers"]["test"]["host_processes"][0]["env"]["EFFIGY_PROFILE_DATABASE"], "acme_test")
        self.assertEqual(eff["containers"]["hybrid"]["host_processes"][0]["env"]["EFFIGY_PROFILE_DATABASE"], "acme")
        self.assertEqual(eff["containers"]["hybrid"]["data_from"], "stack")

    def test_postgres_only_profile_never_borrows_dev_data(self) -> None:
        eff = self.fixture(inputs={**self.PROFILE_INPUTS, "profiles.test_services": "postgres"}).effective()
        for container in ("test", "test-db"):
            self.assertNotIn("data_from", eff["containers"][container], container)

    def test_parallel_checks_are_opt_in(self) -> None:
        inputs = {**self.PROFILE_INPUTS, "dirs.ui": "packages/ui", "dirs.docs": "docs"}
        default = self.fixture(inputs=inputs).effective()["tasks"]
        for name in ("health", "validate"):
            self.assertTrue(all("task" in step for step in default[name]["run"]), name)
        self.assertEqual([step["task"] for step in default["qa"]["run"][:2]], ["health", "validate"])
        self.assertNotIn("parallel", json.dumps(default["qa"]["run"]))

        tasks = self.fixture(inputs={**inputs, "checks.parallel": True}).effective()["tasks"]
        for name in ("health", "validate"):
            steps = tasks[name]["run"]
            group = steps[-1]["parallel"]
            self.assertEqual(
                [m["task"] for m in group],
                [f"app-client/{name}", f"packages/ui/{name}", f"app-admin/{name}", f"app-front/{name}"],
            )
            self.assertEqual(len(group), 4)
            self.assertEqual(steps[-1]["concurrency"], 4)
            # Everything before the group (docs, api, siblings) stays sequential and first.
            self.assertTrue(all("task" in step for step in steps[:-1]), name)
        qa = tasks["qa"]["run"]
        qa_tasks = [step["task"] for step in qa if "task" in step]
        self.assertEqual(
            qa_tasks,
            ["docs/health", "app-api/health", "docs/validate", "app-api/validate", "docs/qa:docs", "docs/qa:northstar"],
        )
        self.assertNotIn("validate", qa_tasks)  # root validate would repeat every JavaScript package's validate
        qa_group = next(step["parallel"] for step in qa if "parallel" in step)
        self.assertEqual(
            [member["task"] for member in qa_group],
            ["app-client/qa", "packages/ui/qa", "app-admin/qa", "app-front/qa"],
        )
        self.assertEqual(next(step["concurrency"] for step in qa if "parallel" in step), 4)
        self.assertEqual(len([member for member in qa_group if member["task"].endswith("/qa")]), 4)

    def test_unknown_test_inputs_make_dev_test_refuse_instead_of_guessing(self) -> None:
        typo = self.fixture(inputs={**self.PROFILE_INPUTS, "profiles.test_services": "postgress"}).effective()
        run = typo["tasks"]["dev:test"]["run"]
        self.assertIn("profiles.test_services must be full or postgres", run)
        self.assertNotIn("postgress", run)  # the value is never put in the shell command
        self.assertNotIn("profile_env.py", run)
        unknown = self.fixture(inputs={
            **self.PROFILE_INPUTS, "profiles.test_services": "postgres", "profiles.test_database": "elsewhere",
        }).effective()["tasks"]["dev:test"]["run"]
        self.assertIn("profiles.test_database is not one of databases", unknown)
        self.assertNotIn("elsewhere", unknown)
        self.assertNotIn("profile_env.py", unknown)

    # 4. Representative root/child shapes. Physical dirs and catalog aliases split.
    def test_acowtancy_shape(self) -> None:
        fx = self.fixture(inputs={
            "host": "acowtancy.test", "workspace_subdir": "acowtancy",
            "databases": ["acowtancy", "acowtancy_test"],
            "profiles.enabled": True, "profiles.dev": "hybrid",
            "profiles.test_task": "farmyard/host:test:managed",
            "profiles.api_task": "farmyard/api:host", "profiles.jobs_task": "farmyard/jobs:host",
            "profiles.api_health_path": "/health/live",
            "dirs.api": "apps/farmyard", "dirs.front": "apps/cream", "dirs.admin": "apps/dairy",
            "dirs.ui": "packages/froyo", "dirs.client": "packages/cattle-grid",
            "routes.api": "farmyard", "routes.admin": "dairy",
        })
        eff = fx.effective()
        self.assertEqual(eff["bootstrap"]["setup"], DEFAULT_SETUP)
        self.assertEqual(eff["catalog"]["members"]["api"], "apps/farmyard")
        self.assertEqual(eff["catalog"]["members"]["ui"], "packages/froyo")
        self.assert_no_retired(eff)
        self.assert_plan(fx, DEFAULT_SETUP)

    def test_compli_me_shape_physical_and_catalog_paths_split(self) -> None:
        fx = self.fixture(inputs={
            "host": "compli-me.test", "workspace_subdir": "compli-me", "databases": ["compli_me"],
            "workspace.js_root": True, "profiles.enabled": True, "profiles.dev": "hybrid",
            "profiles.test_task": "api/test",
            "dirs.api": "apps/api", "dirs.client": "packages/api-client", "dirs.ui": "packages/ui",
            "dirs.front": "apps/front", "dirs.admin": "apps/admin", "dirs.docs": "docs",
            "catalogs.api": "api", "catalogs.client": "api-client", "catalogs.ui": "ui",
            "catalogs.front": "front", "catalogs.admin": "admin", "catalogs.docs": "docs",
        })
        eff = fx.effective()
        self.assertEqual(eff["bootstrap"]["setup"], JS_ROOT_SETUP)
        self.assertEqual(eff["catalog"]["members"]["admin"], "apps/admin")
        self.assertEqual(eff["tasks"]["health"]["run"][0]["task"], "docs/health")
        self.assertEqual(eff["tasks"]["health"]["run"][1]["task"], "api/health")
        self.assertIn("underlay", eff["catalog"]["members"])
        self.assert_no_retired(eff)
        self.assert_plan(fx, JS_ROOT_SETUP)

    def test_songsprout_shape(self) -> None:
        fx = self.fixture(inputs={
            "host": "songsprout.test", "workspace_subdir": "songsprout", "databases": ["songsprout"],
            "workspace.js_root": True, "profiles.enabled": True, "profiles.dev": "hybrid",
            "profiles.test_task": "nursery/test", "profiles.api_health_path": "/health",
            "profiles.front_health_path": "/login", "profiles.admin_health_path": "/login",
            "dirs.api": "apps/nursery", "dirs.client": "packages/stem", "dirs.ui": "packages/petal",
            "dirs.front": "apps/bloom", "dirs.admin": "apps/greenhouse", "dirs.docs": "docs",
            "catalogs.api": "nursery", "catalogs.client": "stem", "catalogs.ui": "petal",
            "catalogs.front": "bloom", "catalogs.admin": "greenhouse", "catalogs.docs": "trellis",
        })
        eff = fx.effective()
        self.assertEqual(eff["bootstrap"]["setup"], JS_ROOT_SETUP)
        self.assertEqual(eff["catalog"]["members"]["api"], "apps/nursery")
        self.assertEqual(eff["tasks"]["health"]["run"][0]["task"], "trellis/health")
        self.assertEqual(eff["tasks"]["health"]["run"][1]["task"], "nursery/health")
        self.assert_no_retired(eff)
        self.assert_plan(fx, JS_ROOT_SETUP)

    # 5. Consumer pin and path overrides win; the bundle default does not.
    def test_pin_and_path_override(self) -> None:
        fx = self.fixture(inputs={"sources.underlay_rev": OTHER_PIN, "sources.poodle": "vendor/poodle"})
        eff = fx.effective()
        self.assertEqual(self.source(eff, "underlay")["rev"], OTHER_PIN)
        self.assertEqual(self.source(eff, "poodle")["path"], "vendor/poodle")
        self.assertEqual(self.source(eff, "poodle")["rev"], POODLE_PIN)
        plan = self.assert_plan(fx, DEFAULT_SETUP)
        states = {s["name"]: s for s in plan["plan"]["sources"]}
        self.assertEqual(states["underlay"]["rev"], OTHER_PIN)
        self.assertTrue(states["poodle"]["path"].endswith("vendor/poodle"))

    # 6. A missing pin refuses at parse; the plan reports the refusal instead of an empty success.
    def test_missing_pin_refuses(self) -> None:
        fx = self.fixture(inputs={"sources.poodle_rev": ""})
        payload = envelope(["--repo", str(fx.consumer), "config", "--inspect"], fx.consumer)
        self.assertNotEqual(payload["_exit"], 0)
        self.assertIn("rev", payload["error"]["message"])
        plan = envelope(["bootstrap", "--plan"], fx.consumer)["result"]
        self.assertIn("rev", plan["manifest_unreadable"])
        self.assertEqual(plan["plan"]["setup"], [])

    # 7. Setup selectors resolve to built-ins or ordinary tasks.
    def test_setup_selectors_resolve(self) -> None:
        eff = self.fixture().effective()
        for selector in DEFAULT_SETUP:
            if selector not in ("secrets init --if-missing", "container up --detach"):
                self.assertIn(selector, eff["tasks"], f"setup selector `{selector}` has no task")
        self.assertIn("bootstrap-silo.rhai", json.dumps(eff["tasks"]["silo:reconcile"]))
        self.assertIn("ui-setup.sh", json.dumps(eff["tasks"]["deps:prepare"]))

    # 8. An explicit bundle source reports the required version on v0.16.0 (the only legacy binary exercised here).
    def test_version_floor_is_declared_and_v016_refuses(self) -> None:
        export = (BUNDLE / "export.toml").read_text(encoding="utf-8")
        self.assertIn('minimum_effigy_version = "0.19.0"', export)
        self.assertIn('extend = ["secrets"]', export)
        legacy = os.environ.get("EFFIGY_V016_BIN")
        if not legacy:
            self.skipTest("set EFFIGY_V016_BIN to published Effigy v0.16.0")
        fx = self.fixture()
        proc = subprocess.run([legacy, "--repo", str(fx.consumer), "config", "--inspect"],
                              cwd=fx.consumer, capture_output=True, text=True, timeout=180, check=False)
        self.assertNotEqual(proc.returncode, 0, "v0.16.0 accepted the v0.19.0 bundle")
        output = proc.stdout + proc.stderr
        self.assertIn("0.19.0", output)
        self.assertIn("0.16.0", output)

    # 9. One run of deps:prepare in a fixture with no package manifests: compiles and dispatches.
    def test_deps_prepare_helper_dispatches(self) -> None:
        fx = self.fixture()
        proc = run_effigy(["--repo", str(fx.consumer), "deps:prepare"], fx.consumer)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("unsupported ui setup target", proc.stdout + proc.stderr)

    def test_bootstrap_initializes_missing_vault_and_preserves_it_on_rerun(self) -> None:
        fx = self.fixture(
            inputs={"sources.siblings": False},
            extra_toml='\n[bootstrap]\nsetup = ["secrets init --if-missing"]\n',
        )
        env = dict(os.environ, EFFIGY_SECRET_PASSPHRASE="fixture-passphrase")

        first = run_effigy(["bootstrap", "--no-start"], fx.consumer, env)
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        before = self.bootstrap_doctor_names(fx.consumer, env)
        self.assertTrue(before, "bootstrap left the fresh fixture vault without declared keys")

        second = run_effigy(["bootstrap", "--no-start"], fx.consumer, env)
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        after = self.bootstrap_doctor_names(fx.consumer, env)
        self.assertEqual(after, before, "rerunning bootstrap changed the vault key names")

    def bootstrap_doctor_names(self, consumer: Path, env: dict[str, str]) -> list[str]:
        proc = run_effigy(["--json", "secrets", "doctor"], consumer, env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout).get("result") or {}
        keys = result.get("keys")
        self.assertIsInstance(keys, list, f"doctor returned no key list: {sorted(result)}")
        return sorted(key["name"] for key in keys)

    # 10. Every bundle secret key is an app-process key: `tasks` (plus `rhai`,
    # and `artifacts` for the object-store pair) and never `containers`. That is
    # what lets a locked vault start a backing-only stack unattended while the
    # managed session's task delivery still carries the keys to the API and jobs
    # processes.
    APP_SECRET_TARGETS = {
        "auth_jwt_private_key": ["tasks", "rhai"],
        "auth_jwt_public_key": ["tasks", "rhai"],
        "auth_oauth_secret_key": ["tasks", "rhai"],
        "encryption_key": ["tasks", "rhai"],
        "ai_router_api_key": ["tasks", "rhai"],
        "aws_access_key_id": ["tasks", "artifacts", "rhai"],
        "aws_secret_access_key": ["tasks", "artifacts", "rhai"],
        "smtp_password": ["tasks"],
        "auth_google_client_secret": ["tasks"],
    }

    def test_bundle_secret_keys_never_render_a_containers_target(self) -> None:
        eff = self.fixture().effective()
        keys = eff["secrets"]["keys"]
        for name, targets in self.APP_SECRET_TARGETS.items():
            self.assertIn(name, keys, name)
            self.assertEqual(keys[name]["targets"], targets, name)
        for name, declaration in keys.items():
            self.assertNotIn("containers", declaration["targets"], f"`{name}` still targets containers")
        # Delivery is the session's, not the container's environment: the
        # containerized dev session must still require secrets so its tasks get them.
        self.assertEqual(eff["tasks"]["dev"]["secrets"], "required")

    # 10a. A consumer `[secrets.keys.*]` override keeps its own targets; the
    # bundle only declares the shared contract and never puts `containers` back.
    def test_consumer_secret_key_override_keeps_its_own_targets(self) -> None:
        extra = (
            "\n[secrets.keys.encryption_key]\nrequired = false\n"
            'targets = ["tasks", "containers", "rhai"]\n'
            'description = "consumer override"\n'
        )
        keys = self.fixture(extra_toml=extra).effective()["secrets"]["keys"]
        self.assertEqual(keys["encryption_key"]["targets"], ["tasks", "containers", "rhai"])
        self.assertEqual(keys["encryption_key"]["description"], "consumer override")
        self.assertEqual(keys["auth_jwt_private_key"]["targets"], ["tasks", "rhai"])


if __name__ == "__main__":
    unittest.main()
