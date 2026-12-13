#!/usr/bin/env python3.11
"""Local dev secret generation: the `[secrets.vault].generate` hook and its extra generator.

Each case writes a nonsecret consumer fixture into a fresh mktemp root, points
`[bundle].base` at this checkout, and runs `effigy secrets init` (or a probe
task that needs the vault, or the `secrets:generate-dev-bundle` task) there
with a throwaway passphrase. Nothing starts a
container or touches a shared engine. It needs Effigy 0.18.3 or later on PATH.
"""

from __future__ import annotations

import base64
import hashlib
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
    "if args.contains(\"--force\") { log(\"[probe-extra] saw-force\"); }\n"
    "// A well-behaved extra generator honours --force like the bundle one: keep\n"
    "// existing keys on a plain run, rotate on a forced one. The values are\n"
    "// fixture constants, never real secrets.\n"
    "if args.contains(\"--force\") {\n"
    "    secrets::set_many(#{ app_extra_key: \"extra-rotated\" });\n"
    "    log(\"[ok] consumer rotated app_extra_key\");\n"
    "} else if !secrets::has(\"app_extra_key\") {\n"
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


def digest(value: str | None) -> str | None:
    """Hash a stored value so comparisons never log the value itself."""
    return hashlib.sha256(value.encode()).hexdigest() if value is not None else None


def normalise_b64(value: str) -> bytes:
    """Decode standard or URL-safe base64 without requiring padding."""
    text = value.replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text)


def jwt_pair_matches(private_key: str, public_key: str) -> bool:
    """Check the halves came from one generation: Effigy's private blob is a
    PKCS8-style DER encoding that carries the 32-byte public key last, and the
    public value is that same key raw. A privately generated half paired with a
    stranger's half fails this check."""
    try:
        private_raw = normalise_b64(private_key)
        public_raw = normalise_b64(public_key)
    except (ValueError, base64.binascii.Error):
        return False
    return len(public_raw) == 32 and len(private_raw) > 32 and private_raw[-32:] == public_raw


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

    def assert_vault_snapshot_unchanged(
        self, fx: Fixture, before: dict[str, str | None], absent: set[str]
    ) -> None:
        """Check every snapshotted key: `absent` names stay missing, the rest
        keep their exact pre-call digests. Values never leave the vault."""
        for name, old in before.items():
            with self.subTest(name=name):
                if name in absent:
                    self.assertIsNone(stored_value(fx, name), name)
                else:
                    self.assertIsNotNone(old, name)
                    self.assertEqual(digest(stored_value(fx, name)), old, name)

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

    # 7. Only the private half present, no --force: the chain refuses before
    #    any write. The full pre-call vault snapshot (every bundle key plus the
    #    extra key, by hash) is unchanged afterwards except the deliberately
    #    removed halves, which stay missing — so the extra step never ran and
    #    no other key was touched either. Compared by hash, never by value.
    def test_lone_private_half_refuses_without_force(self) -> None:
        fx = self.extra_fixture()
        self.assertEqual(run(fx, "secrets", "init").returncode, 0)
        before = {name: digest(stored_value(fx, name)) for name in GENERATED | {"app_extra_key"}}
        self.assertTrue(all(value is not None for value in before.values()))
        self.assertEqual(run(fx, "secrets", "unset", "auth_jwt_public_key").returncode, 0)
        self.assertEqual(run(fx, "secrets", "unset", "app_extra_key").returncode, 0)

        proc = run(fx, "secrets:generate-dev-bundle")
        text = output(proc)
        self.assertNotEqual(proc.returncode, 0, text)
        self.assertIn("auth_jwt_public_key is missing", text)
        self.assertIn("--force", text)
        self.assert_vault_snapshot_unchanged(
            fx, before, {"auth_jwt_public_key", "app_extra_key"}
        )

    # 8. Only the public half present, no --force: same refusal, mirrored;
    #    the full vault snapshot is unchanged except the removed halves.
    def test_lone_public_half_refuses_without_force(self) -> None:
        fx = self.extra_fixture()
        self.assertEqual(run(fx, "secrets", "init").returncode, 0)
        before = {name: digest(stored_value(fx, name)) for name in GENERATED | {"app_extra_key"}}
        self.assertTrue(all(value is not None for value in before.values()))
        self.assertEqual(run(fx, "secrets", "unset", "auth_jwt_private_key").returncode, 0)
        self.assertEqual(run(fx, "secrets", "unset", "app_extra_key").returncode, 0)

        proc = run(fx, "secrets:generate-dev-bundle")
        text = output(proc)
        self.assertNotEqual(proc.returncode, 0, text)
        self.assertIn("auth_jwt_private_key is missing", text)
        self.assertIn("--force", text)
        self.assert_vault_snapshot_unchanged(
            fx, before, {"auth_jwt_private_key", "app_extra_key"}
        )

    # 9. Either lone half with --force: both halves rotate and match, proved by
    #    deriving the public key from the private blob (hashes compared, values
    #    never logged).
    def test_lone_half_with_force_rotates_a_matched_pair(self) -> None:
        for missing in ("auth_jwt_public_key", "auth_jwt_private_key"):
            with self.subTest(missing=missing):
                fx = self.extra_fixture()
                self.assertEqual(run(fx, "secrets", "init").returncode, 0)
                kept = "auth_jwt_private_key" if missing == "auth_jwt_public_key" else "auth_jwt_public_key"
                before = digest(stored_value(fx, kept))
                self.assertEqual(run(fx, "secrets", "unset", missing).returncode, 0)

                proc = run(fx, "secrets:generate-dev-bundle", "--force")
                text = output(proc)
                self.assertEqual(proc.returncode, 0, text)
                private = stored_value(fx, "auth_jwt_private_key")
                public = stored_value(fx, "auth_jwt_public_key")
                self.assertIsNotNone(private)
                self.assertIsNotNone(public)
                assert private is not None and public is not None
                self.assertNotEqual(digest(private if kept == "auth_jwt_private_key" else public), before)
                self.assertTrue(jwt_pair_matches(private, public), missing)

    # 10. --force rotates an existing consumer extra key (and a bundle key).
    def test_force_rotates_an_existing_extra_key(self) -> None:
        fx = self.extra_fixture()
        self.assertEqual(run(fx, "secrets", "init").returncode, 0)
        extra_before = digest(stored_value(fx, "app_extra_key"))
        bundle_before = digest(stored_value(fx, "encryption_key"))
        self.assertIsNotNone(extra_before)

        proc = run(fx, "secrets:generate-dev-bundle", "--force")
        text = output(proc)
        self.assertEqual(proc.returncode, 0, text)
        self.assertNotEqual(digest(stored_value(fx, "app_extra_key")), extra_before)
        self.assertNotEqual(digest(stored_value(fx, "encryption_key")), bundle_before)

    # 11. The generator's arguments reach the extra script as `args`.
    def test_arguments_reach_the_extra_script(self) -> None:
        fx = self.extra_fixture()
        self.assertEqual(run(fx, "secrets", "init").returncode, 0)
        plain = output(run(fx, "secrets:generate-dev-bundle"))
        self.assertNotIn("[probe-extra] saw-force", plain)
        forced = output(run(fx, "secrets:generate-dev-bundle", "--force"))
        self.assertIn("[probe-extra] saw-force", forced)

    # 12. The documented full chain: the `secrets:generate-dev-bundle` task
    #     fills a missing vault, and the same task with --force rotates
    #     everything to a fresh matched pair.
    def test_generate_dev_task_runs_the_full_chain(self) -> None:
        fx = self.extra_fixture()
        eff = fx.effective()
        generate_dev = eff["tasks"]["secrets:generate-dev-bundle"]
        self.assertEqual(generate_dev["run_in"], "host")
        self.assertEqual(len(generate_dev["run"]), 1)
        self.assertTrue(generate_dev["run"][0]["rhai"].endswith("scripts/generate-dev-secrets.rhai"))

        proc = run(fx, "secrets:generate-dev-bundle")
        text = output(proc)
        self.assertEqual(proc.returncode, 0, text)
        for name in GENERATED | {"app_extra_key"}:
            with self.subTest(name=name):
                self.assertIsNotNone(stored_value(fx, name), name)
        private = stored_value(fx, "auth_jwt_private_key")
        public = stored_value(fx, "auth_jwt_public_key")
        assert private is not None and public is not None
        self.assertTrue(jwt_pair_matches(private, public))

        before = {name: digest(stored_value(fx, name)) for name in ("auth_jwt_private_key", "encryption_key", "app_extra_key")}
        proc = run(fx, "secrets:generate-dev-bundle", "--force")
        text = output(proc)
        self.assertEqual(proc.returncode, 0, text)
        self.assertIn("[probe-extra] saw-force", text)
        for name, old in before.items():
            with self.subTest(name=name):
                self.assertIsNotNone(stored_value(fx, name), name)
                self.assertNotEqual(digest(stored_value(fx, name)), old, name)
        rotated_private = stored_value(fx, "auth_jwt_private_key")
        rotated_public = stored_value(fx, "auth_jwt_public_key")
        assert rotated_private is not None and rotated_public is not None
        self.assertTrue(jwt_pair_matches(rotated_private, rotated_public))

    # 13. A consumer that already owns `secrets:generate-dev` (Acowtancy does)
    #     keeps it as a wrapper forwarding `{args}` to the bundle task. The
    #     wrapper shadows the bundle name without breaking the chain: the
    #     consumer selector fills a missing vault, and with --force it rotates
    #     everything, including the extra key.
    def test_consumer_wrapper_selector_runs_the_full_chain(self) -> None:
        fx = self.fixture(
            inputs={"secrets.generate_extra": "scripts/extra-secrets.rhai"},
            extra_toml=(
                APP_EXTRA_KEY
                + "\n[tasks.\"secrets:generate-dev\"]\n"
                + "run = [{ rhai = \"scripts/forward-dev-secrets.rhai\" }]\n"
                + "run_in = \"host\"\n"
            ),
        )
        (fx.consumer / "scripts").mkdir()
        (fx.consumer / "scripts" / "extra-secrets.rhai").write_text(EXTRA_SCRIPT, encoding="utf-8")
        # The wrapper stays in-process so it shares the vault context: a shell
        # `effigy ...` step would spawn a subprocess without the passphrase.
        (fx.consumer / "scripts" / "forward-dev-secrets.rhai").write_text(
            'task::run("secrets:generate-dev-bundle", args);\n', encoding="utf-8"
        )
        eff = fx.effective()
        # The consumer selector wins the name, and the bundle task stays whole.
        wrapper_run = eff["tasks"]["secrets:generate-dev"]["run"]
        self.assertEqual(len(wrapper_run), 1)
        self.assertEqual(wrapper_run[0]["rhai"], "scripts/forward-dev-secrets.rhai")
        bundle_run = eff["tasks"]["secrets:generate-dev-bundle"]["run"]
        self.assertEqual(len(bundle_run), 1)
        self.assertTrue(bundle_run[0]["rhai"].endswith("scripts/generate-dev-secrets.rhai"))

        proc = run(fx, "secrets:generate-dev")
        text = output(proc)
        self.assertEqual(proc.returncode, 0, text)
        for name in GENERATED | {"app_extra_key"}:
            with self.subTest(name=name):
                self.assertIsNotNone(stored_value(fx, name), name)

        before = {name: digest(stored_value(fx, name)) for name in ("auth_jwt_private_key", "encryption_key", "app_extra_key")}
        proc = run(fx, "secrets:generate-dev", "--force")
        text = output(proc)
        self.assertEqual(proc.returncode, 0, text)
        self.assertIn("[probe-extra] saw-force", text)
        for name, old in before.items():
            with self.subTest(name=name):
                self.assertIsNotNone(stored_value(fx, name), name)
                self.assertNotEqual(digest(stored_value(fx, name)), old, name)
        rotated_private = stored_value(fx, "auth_jwt_private_key")
        rotated_public = stored_value(fx, "auth_jwt_public_key")
        assert rotated_private is not None and rotated_public is not None
        self.assertTrue(jwt_pair_matches(rotated_private, rotated_public))


if __name__ == "__main__":
    unittest.main()
