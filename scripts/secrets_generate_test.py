#!/usr/bin/env python3.11
"""Local dev secret generation: the `[secrets.vault].generate` hook and its extra generator.

Each case writes a nonsecret consumer fixture into a fresh mktemp root, points
`[bundle].base` at this checkout, and runs `effigy secrets init` (or a probe
task that needs the vault) there with a throwaway passphrase. Nothing starts a
container or touches a shared engine. It needs Effigy 0.18.3 or later on PATH.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

from bootstrap_sources_test import BUNDLE, EFFIGY, Fixture

PASSPHRASE = "fixture-passphrase"
# Keys the bundle generator stores (scripts/generate-dev-secrets.rhai).
GENERATED = {
    "auth_jwt_private_key",
    "auth_jwt_public_key",
    "auth_oauth_secret_key",
    "encryption_key",
    "aws_access_key_id",
    "aws_secret_access_key",
    "ai_router_api_key",
}
APP_EXTRA_KEY = (
    "[secrets.keys.app_extra_key]\n"
    "required = false\n"
    "targets = [\"rhai\"]\n"
)
EXTRA_SCRIPT = (
    "if secrets::has(\"encryption_key\") { log(\"[probe] bundle key visible to extra step\"); }\n"
    "if !secrets::has(\"app_extra_key\") {\n"
    "    secrets::set_many(#{ app_extra_key: \"extra-value\" });\n"
    "    log(\"[ok] consumer queued app_extra_key\");\n"
    "}\n"
)


def run(fx: Fixture, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, EFFIGY_SECRET_PASSPHRASE=PASSPHRASE)
    return subprocess.run(
        [EFFIGY, *args],
        cwd=fx.consumer,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        stdin=subprocess.DEVNULL,
        check=False,
    )


def output(proc: subprocess.CompletedProcess[str]) -> str:
    return proc.stdout + proc.stderr


def stored_value(fx: Fixture, name: str) -> str | None:
    proc = run(fx, "secrets", "get", name)
    if proc.returncode != 0:
        return None
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    return lines[-1] if lines else None


def declared_names(fx: Fixture) -> set[str]:
    proc = run(fx, "--json", "secrets", "list")
    assert proc.returncode == 0, output(proc)
    return {key["name"] for key in json.loads(proc.stdout)["result"]["keys"]}


class SecretGenerateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="secrets-generate-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.count = 0

    def fixture(self, **kwargs) -> Fixture:
        self.count += 1
        root = self.tmp / f"case-{self.count}"
        root.mkdir()
        return Fixture(root, **kwargs)

    def extra_fixture(self, extra_toml: str = APP_EXTRA_KEY) -> Fixture:
        fx = self.fixture(
            inputs={"secrets.generate_extra": "scripts/extra-secrets.rhai"},
            extra_toml=extra_toml,
        )
        (fx.consumer / "scripts").mkdir()
        (fx.consumer / "scripts" / "extra-secrets.rhai").write_text(EXTRA_SCRIPT, encoding="utf-8")
        return fx

    # 1. Bundle default: the hook is the bundle generator, the extra task is a no-op.
    def test_default_hook_stores_bundle_keys_and_runs_no_extra(self) -> None:
        fx = self.fixture()
        eff = fx.effective()
        generate = eff["secrets"]["vault"]["generate"]
        self.assertEqual(set(generate), {"rhai", "run_in"})
        self.assertTrue(generate["rhai"].endswith("scripts/generate-dev-secrets.rhai"), generate)
        self.assertEqual(eff["tasks"]["secrets:generate-extra"]["run"], "true")

        proc = run(fx, "secrets", "init")
        self.assertEqual(proc.returncode, 0, output(proc))
        self.assertNotIn("probe", output(proc))
        self.assertEqual(stored_value(fx, "aws_access_key_id"), "minioadmin")
        self.assertIsNotNone(stored_value(fx, "encryption_key"))
        self.assertIsNone(stored_value(fx, "app_extra_key"))

    # 2. A consumer extra generator runs after the bundle keys and can see them.
    def test_extra_generator_runs_after_bundle_keys(self) -> None:
        fx = self.extra_fixture()
        eff = fx.effective()
        self.assertEqual(eff["tasks"]["secrets:generate-extra"]["run"], [{"rhai": "scripts/extra-secrets.rhai"}])

        proc = run(fx, "secrets", "init")
        text = output(proc)
        self.assertEqual(proc.returncode, 0, text)
        self.assertIn("[probe] bundle key visible to extra step", text)
        self.assertEqual(stored_value(fx, "app_extra_key"), "extra-value")
        self.assertIsNotNone(stored_value(fx, "encryption_key"))
        self.assertLessEqual(GENERATED, declared_names(fx))

    # 3. A `secrets = "required"` task on a missing vault runs the whole chain.
    def test_required_task_startup_runs_bundle_and_extra_generators(self) -> None:
        fx = self.extra_fixture(
            "[secrets.keys.app_extra_key]\nrequired = true\ntargets = [\"tasks\", \"rhai\"]\n\n"
            "[tasks.probe]\n"
            "description = \"Probe the dev secrets\"\n"
            "run = \"echo probe-ran extra=$APP_EXTRA_KEY\"\n"
            "run_in = \"host\"\n"
            "secrets = \"required\"\n"
        )
        proc = run(fx, "probe")
        text = output(proc)
        self.assertEqual(proc.returncode, 0, text)
        self.assertIn("probe-ran extra=extra-value", text)
        self.assertIsNotNone(stored_value(fx, "encryption_key"))

    # 4. A consumer that replaces `generate` with its own hook still does so, unchanged.
    #    The override also makes `generate_extra` inert: nothing runs the extra task.
    def test_consumer_generate_override_replaces_the_bundle_generator(self) -> None:
        fx = self.fixture(
            inputs={"secrets.generate_extra": "scripts/extra-secrets.rhai"},
            extra_toml=(
                "[secrets.vault]\n"
                "generate = { rhai = \"scripts/own-secrets.rhai\", run_in = \"host\" }\n\n"
                "[secrets.keys.own_key]\nrequired = false\ntargets = [\"rhai\"]\n"
                + APP_EXTRA_KEY
            ),
        )
        (fx.consumer / "scripts").mkdir()
        (fx.consumer / "scripts" / "own-secrets.rhai").write_text(
            "secrets::set_many(#{ own_key: \"own-value\" });\n", encoding="utf-8"
        )
        (fx.consumer / "scripts" / "extra-secrets.rhai").write_text(EXTRA_SCRIPT, encoding="utf-8")
        eff = fx.effective()
        self.assertEqual(set(eff["secrets"]["vault"]["generate"]), {"rhai", "run_in"})

        proc = run(fx, "secrets", "init")
        text = output(proc)
        self.assertEqual(proc.returncode, 0, text)
        self.assertEqual(stored_value(fx, "own_key"), "own-value")
        self.assertIsNone(stored_value(fx, "encryption_key"))
        self.assertNotIn("[probe] bundle key visible to extra step", text)
        self.assertIsNone(stored_value(fx, "app_extra_key"))

    # 5. A missing extra script fails the hook instead of skipping silently.
    def test_missing_extra_script_fails_the_hook(self) -> None:
        fx = self.fixture(inputs={"secrets.generate_extra": "scripts/missing.rhai"})
        proc = run(fx, "secrets", "init")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("secrets:generate-extra", output(proc))

    # 6. The input is declared with a safe empty default and no executor change.
    def test_generate_extra_input_declares_an_empty_default(self) -> None:
        schema = tomllib.loads((BUNDLE / "bundle.toml").read_text(encoding="utf-8"))
        inputs = {entry["name"]: entry for entry in schema["inputs"]}
        entry = inputs["secrets.generate_extra"]
        self.assertEqual(entry["type"], "string")
        self.assertEqual(entry["default"], "")


if __name__ == "__main__":
    unittest.main()
