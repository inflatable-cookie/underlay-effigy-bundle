#!/usr/bin/env python3
"""Hermetic tests for profile_env.py. No Effigy, containers or external network."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import profile_env  # noqa: E402

DECLARED = {
    "api": "api.acme.test",
    "front": "acme.test",
    "admin": "admin.acme.test",
    "s3": "s3.acme.test",
}

# Underlay deprecated the unprefixed public variables in 0.13 and removes its
# compatibility bridge in the next minor; the profile supplies the
# `EFFIGY_PROFILE_*_PUBLIC_URL` values instead.
LEGACY_PUBLIC_NAMES = [f"PUBLIC_{part}" for part in ("HOST", "SCHEME", "PORT")]


def route(kind: str, declared: str, effective: str, service: str | None = None) -> dict:
    entry = {"kind": kind, "declared": declared, "effective": effective, "service": service}
    if kind == "http":
        entry["origin"] = f"https://{effective}"
    return entry


STATUS = {
    "services": [
        {"name": "dbgate", "ports": ["127.0.0.1:11930->3000/tcp"]},
        {"name": "postgres", "ports": ["127.0.0.1:11932->5432/tcp"]},
        {"name": "silo", "ports": ["127.0.0.1:11940-11941->9000-9001/tcp"]},
        {"name": "mailpit", "ports": ["127.0.0.1:11925->8025", "11926->1025/tcp"]},
    ]
}


def report(scope: str = "") -> dict:
    """Shape of `effigy container hybrid hosts --json` for a scoped checkout."""
    apex = f"acme{scope}.test"
    return {
        "cookie_domain": f"s3.{apex}",
        "routes": [
            route("http", "s3.acme.test", f"s3.{apex}", "silo"),
            route("http", "dbgate.acme.test", f"dbgate.{apex}", "dbgate"),
            route("tcp", "smtp.s3.acme.test", f"smtp.s3.{apex}", "mailpit"),
            route("tcp", "postgres.s3.acme.test", f"postgres.s3.{apex}", "postgres"),
            route("http", "api.acme.test", f"api.{apex}"),
            route("http", "acme.test", apex),
            route("http", "admin.acme.test", f"admin.{apex}"),
        ],
    }


class AppEnvironmentTest(unittest.TestCase):
    def test_primary_checkout_uses_declared_names(self) -> None:
        env = profile_env.app_environment(report(), STATUS, DECLARED, "acme")
        self.assertEqual(env["EFFIGY_PROFILE_API_PUBLIC_URL"], "https://api.acme.test")
        self.assertEqual(env["EFFIGY_PROFILE_FRONT_PUBLIC_URL"], "https://acme.test")
        self.assertEqual(env["EFFIGY_PROFILE_ADMIN_PUBLIC_URL"], "https://admin.acme.test")
        for legacy in LEGACY_PUBLIC_NAMES:
            self.assertNotIn(legacy, env)
        self.assertEqual(env["CORS_ORIGINS"], "https://acme.test,https://admin.acme.test")
        self.assertEqual(env["COOKIE_DOMAIN"], ".acme.test")
        self.assertEqual(env["DATABASE_URL"], "postgres://postgres:secret@127.0.0.1:11932/acme")
        self.assertEqual((env["SMTP_HOST"], env["SMTP_PORT"]), ("127.0.0.1", "11926"))
        self.assertEqual(env["EFFIGY_PROFILE_S3_ENDPOINT"], "http://127.0.0.1:11940")
        self.assertEqual(env["AWS_EC2_METADATA_DISABLED"], "true")
        self.assertEqual(env["AWS_ACCESS_KEY_ID"], "minioadmin")
        self.assertEqual(env["EFFIGY_PROFILE_S3_PUBLIC_URL"], "https://s3.acme.test")

    def test_worktree_uses_effective_names_everywhere(self) -> None:
        env = profile_env.app_environment(report("-w1234abcd"), STATUS, DECLARED, "acme")
        self.assertEqual(env["EFFIGY_PROFILE_API_PUBLIC_URL"], "https://api.acme-w1234abcd.test")
        self.assertEqual(env["COOKIE_DOMAIN"], ".acme-w1234abcd.test")
        for value in env.values():
            self.assertNotIn("//acme.test", value)

    def test_nonstandard_gateway_port_reaches_public_urls(self) -> None:
        moved = report()
        for entry in moved["routes"]:
            if entry["kind"] == "http":
                entry["origin"] += ":8443"
        env = profile_env.app_environment(moved, STATUS, DECLARED, "acme")
        self.assertEqual(env["EFFIGY_PROFILE_API_PUBLIC_URL"], "https://api.acme.test:8443")
        self.assertEqual(env["EFFIGY_PROFILE_GATEWAY_HTTPS_PORT"], "8443")

    def test_missing_route_or_alias_refuses(self) -> None:
        without_admin = report()
        without_admin["routes"] = [r for r in without_admin["routes"] if r["declared"] != "admin.acme.test"]
        with self.assertRaisesRegex(profile_env.ProfileError, "admin"):
            profile_env.app_environment(without_admin, STATUS, DECLARED, "acme")
        without_postgres = {"services": [e for e in STATUS["services"] if e["name"] != "postgres"]}
        with self.assertRaisesRegex(profile_env.ProfileError, "postgres"):
            profile_env.app_environment(report(), without_postgres, DECLARED, "acme")

    def test_published_port_handles_ranges_and_bare_mappings(self) -> None:
        self.assertEqual(profile_env.published_port(STATUS, "silo", 9001), 11941)
        self.assertEqual(profile_env.published_port(STATUS, "mailpit", 8025), 11925)
        with self.assertRaises(profile_env.ProfileError):
            profile_env.published_port(STATUS, "silo", 9002)

    def test_custom_front_label_still_finds_apex(self) -> None:
        self.assertEqual(profile_env.shared_apex(["api.acme.test", "www.acme.test", "admin.acme.test"]), "acme.test")
        with self.assertRaises(profile_env.ProfileError):
            profile_env.shared_apex(["api.acme.test", "admin.other.dev"])


class ExecSeamTest(unittest.TestCase):
    """The supervisor's HOST/PORT must reach the app through the real exec seam.

    A fake `effigy` stands in for the nested selector boundary: it records the
    environment it receives and spawns the task that selector would run. The
    queries it answers are Effigy's report envelopes, so `profile_env.py`
    runs its production `exec` path unchanged.
    """

    FAKE_EFFIGY = '''#!__PYTHON__
import json, os, subprocess, sys
HOSTS = json.loads(__HOSTS__)
STATUS = json.loads(__STATUS__)
args = sys.argv[1:]
if args[-2:] == ["hosts", "--json"]:
    print(json.dumps({"ok": True, "result": HOSTS}))
elif args[-2:] == ["status", "--json"]:
    print(json.dumps({"ok": True, "result": STATUS}))
else:
    record = {
        "stage": "selector",
        "argv": args,
        "HOST": os.environ.get("HOST"),
        "PORT": os.environ.get("PORT"),
        "API_PUBLIC_URL": os.environ.get("EFFIGY_PROFILE_API_PUBLIC_URL"),
        "legacy_public": sorted(k for k in os.environ if k.startswith("PUBLIC_")),
    }
    with open(__OUT__, "w", encoding="utf-8") as handle:
        json.dump(record, handle)
    task = subprocess.run([
        sys.executable,
        "-c",
        "import json,os,sys; json.dump({'HOST': os.environ.get('HOST'), 'PORT': os.environ.get('PORT')}, open(sys.argv[1], 'w'))",
        __OUT__ + ".task",
    ])
    sys.exit(7 if task.returncode == 0 else task.returncode)
'''

    def test_host_and_port_survive_exec_and_the_nested_selector(self) -> None:
        import http.server
        import json
        import os
        import socket
        import subprocess
        import tempfile
        import threading

        class Ready(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args: object) -> None:
                pass

        def listening_port() -> int:
            sock = socket.socket()
            self.addCleanup(sock.close)
            sock.bind(("127.0.0.1", 0))
            sock.listen(8)
            return sock.getsockname()[1]

        silo = http.server.HTTPServer(("127.0.0.1", 0), Ready)
        threading.Thread(target=silo.serve_forever, daemon=True).start()
        self.addCleanup(silo.server_close)
        self.addCleanup(silo.shutdown)
        postgres, mailpit = listening_port(), listening_port()
        status = {
            "services": [
                {"name": "postgres", "ports": [f"127.0.0.1:{postgres}->5432/tcp"]},
                {"name": "mailpit", "ports": [f"127.0.0.1:{mailpit}->1025/tcp"]},
                {"name": "silo", "ports": [f"127.0.0.1:{silo.server_port}->9000/tcp"]},
            ]
        }

        with tempfile.TemporaryDirectory() as root:
            out = Path(root, "selector.json")
            bin_dir = Path(root, "bin")
            bin_dir.mkdir()
            fake = bin_dir / "effigy"
            fake.write_text(
                self.FAKE_EFFIGY.replace("__PYTHON__", sys.executable)
                .replace("__HOSTS__", repr(json.dumps(report())))
                .replace("__STATUS__", repr(json.dumps(status)))
                .replace("__OUT__", json.dumps(str(out))),
                encoding="utf-8",
            )
            fake.chmod(0o755)
            env = {
                key: value
                for key, value in os.environ.items()
                if not key.startswith(("EFFIGY_INTERNAL_", "EFFIGY_MANAGED_HOST_"))
            }
            # An ambient value would mask the check below; the profile is the
            # only thing that could set these for the selector.
            for legacy in LEGACY_PUBLIC_NAMES:
                env.pop(legacy, None)
            env.update({
                "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "EFFIGY_PROFILE_REPO": root,
                "EFFIGY_PROFILE_DATABASE": "acme",
                "EFFIGY_PROFILE_API_DECLARED": "api.acme.test",
                "EFFIGY_PROFILE_FRONT_DECLARED": "acme.test",
                "EFFIGY_PROFILE_ADMIN_DECLARED": "admin.acme.test",
                "EFFIGY_PROFILE_S3_DECLARED": "s3.acme.test",
                "NODE_EXTRA_CA_CERTS": str(Path(root, "ca.pem")),
                "HOST": "127.0.0.1",
                "PORT": "43123",
            })
            command = [
                sys.executable,
                str(Path(__file__).with_name("profile_env.py")),
                "exec", "hybrid", "--", "effigy", "profile:api",
            ]
            proc = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 7, proc.stdout + proc.stderr)
            selector = json.loads(out.read_text(encoding="utf-8"))
            task = json.loads(Path(str(out) + ".task").read_text(encoding="utf-8"))

        self.assertEqual(selector["argv"], ["profile:api"])
        self.assertEqual((selector["HOST"], selector["PORT"]), ("127.0.0.1", "43123"))
        self.assertEqual(selector["API_PUBLIC_URL"], "https://api.acme.test")
        self.assertEqual(selector["legacy_public"], [])
        self.assertEqual((task["HOST"], task["PORT"]), ("127.0.0.1", "43123"))


class ServiceWaitTest(unittest.TestCase):
    def test_waits_until_every_probe_passes(self) -> None:
        calls: list[int] = []

        def becomes_ready(after: int):
            def probe(port: int) -> bool:
                calls.append(port)
                return calls.count(port) > after
            return probe

        profile_env.wait_for_services(
            STATUS,
            {"postgres": (5432, becomes_ready(1)), "silo": (9000, becomes_ready(3))},
            sleep=lambda _: None,
        )
        self.assertEqual(calls.count(11940), 4)
        self.assertEqual(calls.count(11932), 2)

    def test_times_out_naming_the_service(self) -> None:
        now = iter(range(0, 1000, 10))
        with self.assertRaisesRegex(profile_env.ProfileError, "silo"):
            profile_env.wait_for_services(
                STATUS, {"silo": (9000, lambda port: False)}, timeout=30,
                clock=lambda: next(now), sleep=lambda _: None,
            )


class GatewayCaTest(unittest.TestCase):
    def test_private_gateway_ca_comes_from_its_state_root(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "ca").mkdir()
            (Path(root) / "ca" / "rootCA.pem").write_text("pem")
            self.assertEqual(
                profile_env.gateway_ca_file({"EFFIGY_GATEWAY_PRIVATE_STATE_ROOT": root}),
                str(Path(root) / "ca" / "rootCA.pem"),
            )

    def test_shared_gateway_uses_the_mkcert_root(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as caroot:
            (Path(caroot) / "rootCA.pem").write_text("pem")
            self.assertEqual(
                profile_env.gateway_ca_file({}, mkcert_caroot=caroot),
                str(Path(caroot) / "rootCA.pem"),
            )
            self.assertIsNone(profile_env.gateway_ca_file({}, mkcert_caroot=caroot + "-missing"))


class BootstrapTest(unittest.TestCase):
    def test_cors_grants_exactly_the_given_origins(self) -> None:
        script = profile_env.bootstrap_script("acme-media", ["https://acme-wx.test", "https://admin.acme-wx.test"])
        self.assertIn("<AllowedOrigin>https://acme-wx.test</AllowedOrigin>", script)
        self.assertIn("<AllowedOrigin>https://admin.acme-wx.test</AllowedOrigin>", script)
        self.assertEqual(script.count("<AllowedOrigin>"), 2)
        self.assertIn("mc mb local/acme-media --ignore-existing", script)
        self.assertIn("mc anonymous set download local/acme-media", script)

    def test_bootstrap_requires_bucket(self) -> None:
        with self.assertRaisesRegex(profile_env.ProfileError, "BUCKET"):
            profile_env.bootstrap(Path("/repo"), "hybrid", {})


def completed(code: int = 0, out: str = "", err: str = "") -> mock.Mock:
    return mock.Mock(returncode=code, stdout=out, stderr=err)


class DevTestCycleTest(unittest.TestCase):
    def test_empty_task_refuses_before_any_effigy_call(self) -> None:
        with mock.patch.object(profile_env, "effigy") as effigy:
            with self.assertRaisesRegex(profile_env.ProfileError, "profiles.test_task"):
                profile_env.run_test(Path("/repo"), "test", "", 60, {})
            effigy.assert_not_called()

    def test_each_run_wipes_the_test_volumes_before_it_starts(self) -> None:
        with mock.patch.object(profile_env, "effigy", return_value=completed()) as effigy, \
             mock.patch.object(profile_env, "bootstrap"), \
             mock.patch.object(profile_env, "resolved_environment", return_value={}), \
             mock.patch.object(profile_env.subprocess, "run", return_value=completed()):
            profile_env.run_test(Path("/repo"), "test", "acme-api/test", 60, {})
        calls = [call.args[1:] for call in effigy.call_args_list]
        self.assertEqual(calls[0], ("container", "test", "reset", "--wipe-data", "--yes"))
        self.assertEqual(calls[1], ("container", "test", "up", "--detach"))
        self.assertEqual(calls[-1], ("container", "test", "down"))

    def test_only_the_disposable_test_containers_may_be_wiped(self) -> None:
        for container in ("hybrid", "hybrid-release", "stack", "managed-db"):
            with mock.patch.object(profile_env, "effigy") as effigy:
                with self.assertRaisesRegex(profile_env.ProfileError, "refusing to wipe"):
                    profile_env.run_test(Path("/repo"), container, "acme-api/test", 60, {})
                effigy.assert_not_called()

    def test_failed_startup_still_tears_down(self) -> None:
        with mock.patch.object(profile_env, "effigy", side_effect=[completed(), completed(1, err="boom"), completed()]) as effigy:
            with self.assertRaisesRegex(profile_env.ProfileError, "up failed"):
                profile_env.run_test(Path("/repo"), "test", "acme-api/test", 60, {})
        calls = [call.args[1:] for call in effigy.call_args_list]
        self.assertEqual(calls[0], ("container", "test", "reset", "--wipe-data", "--yes"))
        self.assertEqual(calls[-1], ("container", "test", "down"))

    def test_failed_wipe_never_starts_the_stack_and_still_tears_down(self) -> None:
        with mock.patch.object(profile_env, "effigy", side_effect=[completed(1, err="locked"), completed()]) as effigy:
            with self.assertRaisesRegex(profile_env.ProfileError, "reset failed"):
                profile_env.run_test(Path("/repo"), "test-db", "acme-api/test", 60, {}, database_only=True)
        calls = [call.args[1:] for call in effigy.call_args_list]
        self.assertEqual(calls, [("container", "test-db", "reset", "--wipe-data", "--yes"), ("container", "test-db", "down")])

    def test_timeout_returns_124_and_tears_down(self) -> None:
        with mock.patch.object(profile_env, "effigy", return_value=completed()) as effigy, \
             mock.patch.object(profile_env, "bootstrap"), \
             mock.patch.object(profile_env, "resolved_environment", return_value={}), \
             mock.patch.object(profile_env.subprocess, "run",
                               side_effect=profile_env.subprocess.TimeoutExpired("effigy", 1)):
            self.assertEqual(profile_env.run_test(Path("/repo"), "test", "acme-api/test", 1, {}), 124)
        self.assertEqual(effigy.call_args_list[-1].args[1:], ("container", "test", "down"))

    def test_failing_selector_returns_its_code_and_tears_down(self) -> None:
        with mock.patch.object(profile_env, "effigy", return_value=completed()) as effigy, \
             mock.patch.object(profile_env, "resolved_environment", return_value={"DATABASE_URL": "postgres://x"}), \
             mock.patch.object(profile_env.subprocess, "run", return_value=completed(7)) as run:
            code = profile_env.run_test(Path("/repo"), "test-db", "acme-api/test", 60, {}, database_only=True)
        self.assertEqual(code, 7)
        self.assertEqual(run.call_args.kwargs["env"]["DATABASE_URL"], "postgres://x")
        self.assertEqual(effigy.call_args_list[-1].args[1:], ("container", "test-db", "down"))

    def test_database_only_run_skips_the_object_store_and_the_app_environment(self) -> None:
        with mock.patch.object(profile_env, "effigy", return_value=completed()), \
             mock.patch.object(profile_env, "bootstrap") as bootstrap, \
             mock.patch.object(profile_env, "hosts_report") as hosts, \
             mock.patch.object(profile_env, "status_report", return_value=STATUS), \
             mock.patch.object(profile_env, "wait_for_services") as wait, \
             mock.patch.object(profile_env.subprocess, "run", return_value=completed()) as run:
            profile_env.run_test(
                Path("/repo"), "test-db", "acme-api/test", 60, {"EFFIGY_PROFILE_DATABASE": "acme"}, database_only=True
            )
        bootstrap.assert_not_called()
        hosts.assert_not_called()
        self.assertEqual(list(wait.call_args.kwargs["probes"]), ["postgres"])
        env = run.call_args.kwargs["env"]
        self.assertEqual(env["DATABASE_URL"], "postgres://postgres:secret@127.0.0.1:11932/acme")
        for name in ("SMTP_HOST", "EFFIGY_PROFILE_S3_ENDPOINT", "CORS_ORIGINS"):
            self.assertNotIn(name, env)


class ContainerEnvironmentTest(unittest.TestCase):
    def test_plain_service_names_and_the_hybrid_credentials(self) -> None:
        env = profile_env.container_environment("acme", "acme-media", "https://s3.acme.test")
        self.assertEqual(env, {
            "DATABASE_URL": "postgres://postgres:secret@postgres:5432/acme",
            "SMTP_HOST": "mailpit",
            "SMTP_PORT": "1025",
            "EFFIGY_PROFILE_BUCKET": "acme-media",
            "EFFIGY_PROFILE_S3_ENDPOINT": "http://silo:9000",
            "EFFIGY_PROFILE_S3_PUBLIC_URL": "https://s3.acme.test",
            "AWS_ACCESS_KEY_ID": "minioadmin",
            "AWS_SECRET_ACCESS_KEY": "minioadmin",
            "AWS_EC2_METADATA_DISABLED": "true",
        })
        # Every server-side address is a plain Compose service name, so it
        # resolves in a linked worktree whose DNS is scoped to its own base
        # domain; only the browser-facing public URL carries a `.test` name.
        for key, value in env.items():
            if key != "EFFIGY_PROFILE_S3_PUBLIC_URL":
                self.assertNotIn(".test", value, key)
                self.assertNotIn("127.0.0.1", value, key)

    def test_matches_hybrid_service_subset_except_allowlisted_addressing(self) -> None:
        # Derived from the hybrid twin, not from container_environment: a new
        # service variable in app_environment fails here until it is either
        # mirrored or allowlisted below with its reason.
        from urllib.parse import urlsplit

        hybrid = profile_env.app_environment(report("-w1234abcd"), STATUS, DECLARED, "acme")
        container = profile_env.container_environment("acme", "acme-media", "https://s3.acme.test")
        service_keys = {
            "DATABASE_URL", "SMTP_HOST", "SMTP_PORT",
            "EFFIGY_PROFILE_S3_ENDPOINT", "EFFIGY_PROFILE_S3_PUBLIC_URL",
            "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_EC2_METADATA_DISABLED",
        }
        public_keys = {
            "CORS_ORIGINS", "COOKIE_DOMAIN",
            "EFFIGY_PROFILE_API_PUBLIC_URL", "EFFIGY_PROFILE_FRONT_PUBLIC_URL",
            "EFFIGY_PROFILE_ADMIN_PUBLIC_URL", "EFFIGY_PROFILE_GATEWAY_HTTPS_PORT",
        }
        self.assertEqual(set(hybrid), service_keys | public_keys)
        # EFFIGY_PROFILE_BUCKET is the one container-only key: hybrid carries
        # it in host-process env, container mode carries it on the guest tasks.
        self.assertEqual(set(container) - {"EFFIGY_PROFILE_BUCKET"}, service_keys)
        # Credentials are identical, not merely present.
        identical = {key for key in service_keys if container[key] == hybrid[key]}
        self.assertEqual(identical, {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_EC2_METADATA_DISABLED"})
        # Allowlisted addressing differences: same scheme, credentials,
        # database and catalog ports; plain service names instead of
        # published loopback ports.
        hybrid_db, container_db = urlsplit(hybrid["DATABASE_URL"]), urlsplit(container["DATABASE_URL"])
        self.assertEqual(
            (container_db.username, container_db.password, container_db.path),
            (hybrid_db.username, hybrid_db.password, hybrid_db.path),
        )
        self.assertEqual((container_db.hostname, container_db.port), ("postgres", profile_env.POSTGRES_PORT))
        self.assertEqual(hybrid_db.hostname, "127.0.0.1")
        self.assertEqual((container["SMTP_HOST"], container["SMTP_PORT"]), ("mailpit", str(profile_env.SMTP_PORT)))
        self.assertEqual(hybrid["SMTP_HOST"], "127.0.0.1")
        self.assertEqual(container["EFFIGY_PROFILE_S3_ENDPOINT"], f"http://silo:{profile_env.S3_PORT}")
        self.assertTrue(hybrid["EFFIGY_PROFILE_S3_ENDPOINT"].startswith("http://127.0.0.1:"))
        # Allowlisted public-name difference: hybrid takes the effective
        # scoped origin; the container baseline is the declared name, which
        # guest-oxide.sh replaces with the guest's effective origin (effigy#1340).
        self.assertEqual(hybrid["EFFIGY_PROFILE_S3_PUBLIC_URL"], "https://s3.acme-w1234abcd.test")
        self.assertEqual(container["EFFIGY_PROFILE_S3_PUBLIC_URL"], "https://s3.acme.test")


class DatabaseEnvironmentTest(unittest.TestCase):
    def test_database_only_environment_is_the_database_url_alone(self) -> None:
        self.assertEqual(
            profile_env.database_environment(STATUS, "acme_test"),
            {"DATABASE_URL": "postgres://postgres:secret@127.0.0.1:11932/acme_test"},
        )

    def test_a_profile_without_postgres_refuses(self) -> None:
        with self.assertRaisesRegex(profile_env.ProfileError, "postgres"):
            profile_env.database_environment({"services": []}, "acme")


class DevSessionTest(unittest.TestCase):
    def setUp(self) -> None:
        for patcher in (
            mock.patch.object(profile_env, "vault_status", return_value="unlocked"),
            mock.patch.object(profile_env.sys.stdin, "isatty", return_value=True),
            mock.patch.object(profile_env.sys.stdout, "isatty", return_value=True),
            mock.patch.object(profile_env.signal, "signal"),
            mock.patch.object(profile_env, "process_start_token", return_value="test-start"),
        ):
            self.addCleanup(patcher.stop)
            patcher.start()

    def test_quitting_the_tui_always_stops_the_stack(self) -> None:
        tui = mock.Mock(**{"wait.return_value": 3})
        down = mock.Mock(**{"wait.return_value": 0})
        children = [tui, down]
        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "Popen", side_effect=children) as popen:
            self.assertEqual(profile_env.run_dev(Path(repo), "hybrid", "dev:hybrid:tui"), 3)
        self.assertEqual(popen.call_args_list[0].args[0][0], "effigy")
        self.assertEqual(popen.call_args_list[0].args[0][-1], "dev:hybrid:tui")
        self.assertLess(popen.call_args_list[0].args[0].index("--repo"), popen.call_args_list[0].args[0].index("dev:hybrid:tui"))
        self.assertEqual(popen.call_args_list[1].args[0][2:4], ["_down_child", "--repo"])
        self.assertEqual(popen.call_args_list[1].args[0][3], "--repo")

    def test_interrupt_during_the_tui_still_stops_the_stack(self) -> None:
        tui = mock.Mock(**{"wait.side_effect": [KeyboardInterrupt, 0]})
        down = mock.Mock(**{"wait.return_value": 1})
        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "Popen", side_effect=[tui, down]):
            self.assertEqual(profile_env.run_dev(Path(repo), "hybrid", "dev:hybrid:tui"), 1)

    def test_failed_start_keeps_the_services_tab_open(self) -> None:
        class Quit(Exception):
            pass

        def idle():
            raise Quit

        with mock.patch.object(profile_env.subprocess, "run", return_value=mock.Mock(returncode=2)), \
             mock.patch.object(profile_env, "effigy") as effigy:
            with self.assertRaises(Quit):
                profile_env.run_session(Path("/repo"), "hybrid", "dev:hybrid", idle=idle)
            effigy.assert_not_called()

    def test_failed_start_records_the_failure_for_the_wrapper(self) -> None:
        class Quit(Exception):
            pass

        def idle():
            raise Quit

        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "run", return_value=mock.Mock(returncode=2)):
            with self.assertRaises(Quit):
                profile_env.run_session(Path(repo), "hybrid", "dev:hybrid", idle=idle, headless=False)
            self.assertEqual(profile_env.startup_failure(Path(repo), "hybrid"), 2)

    def test_headless_failed_start_exits_promptly_with_its_code(self) -> None:
        def idle():
            self.fail("headless session idled on a failed start")

        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "run", return_value=mock.Mock(returncode=2)):
            code = profile_env.run_session(Path(repo), "hybrid", "dev:hybrid", idle=idle, headless=True)
            recorded = profile_env.startup_failure(Path(repo), "hybrid")
        self.assertEqual(code, 2)
        self.assertEqual(recorded, 2)

    def test_sigterm_after_a_failed_start_exits_with_the_failure(self) -> None:
        def idle():
            handler = profile_env.signal.signal.call_args.args[1]
            handler(profile_env.signal.SIGTERM, None)

        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "run", return_value=mock.Mock(returncode=4)):
            with self.assertRaises(SystemExit) as caught:
                profile_env.run_session(Path(repo), "hybrid", "dev:hybrid", idle=idle, headless=False)
        self.assertEqual(caught.exception.code, 4)

    def test_sigterm_after_a_successful_start_exits_zero(self) -> None:
        def idle():
            handler = profile_env.signal.signal.call_args.args[1]
            handler(profile_env.signal.SIGTERM, None)

        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "run", return_value=mock.Mock(returncode=0)), \
             mock.patch.object(profile_env, "effigy", return_value=mock.Mock(stdout="hosts\n")):
            with self.assertRaises(SystemExit) as caught:
                profile_env.run_session(Path(repo), "hybrid", "dev:hybrid", idle=idle, headless=True)
            recorded = profile_env.startup_failure(Path(repo), "hybrid")
        self.assertEqual(caught.exception.code, 0)
        self.assertEqual(recorded, 0)

    def test_session_headless_reads_the_wrapper_and_managed_flags(self) -> None:
        self.assertTrue(profile_env.session_headless({profile_env.SESSION_HEADLESS_ENV: "1"}))
        self.assertTrue(profile_env.session_headless({"EFFIGY_MANAGED_HEADLESS": "true"}))
        self.assertFalse(profile_env.session_headless({}))
        self.assertFalse(profile_env.session_headless({"EFFIGY_MANAGED_HEADLESS": ""}))
        self.assertFalse(profile_env.session_headless({profile_env.SESSION_HEADLESS_ENV: "1"}, headless=False))
        self.assertTrue(profile_env.session_headless({}, headless=True))

    def test_startup_failure_marker_round_trip_and_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            self.assertEqual(profile_env.startup_failure(root, "hybrid"), 0)
            profile_env.record_startup_failure(root, "hybrid", 3)
            self.assertEqual(profile_env.startup_failure(root, "hybrid"), 3)
            profile_env.clear_startup_failure(root, "hybrid")
            self.assertEqual(profile_env.startup_failure(root, "hybrid"), 0)
            marker = profile_env.session_marker(root, "hybrid")
            marker.parent.mkdir(parents=True, exist_ok=True)
            for body, expected in (('{"code": 0}', 0), ('{"code": 300}', 1), ("not json", 0), ("{}", 0)):
                marker.write_text(body)
                self.assertEqual(profile_env.startup_failure(root, "hybrid"), expected, body)


class DevFlagsTest(unittest.TestCase):
    """`effigy dev --headless`, `--detach` and `stop` reach the managed run."""

    def patch_terminal(self, interactive: bool) -> None:
        for patcher in (
            mock.patch.object(profile_env.sys.stdin, "isatty", return_value=interactive),
            mock.patch.object(profile_env.sys.stdout, "isatty", return_value=interactive),
            mock.patch.object(profile_env.signal, "signal"),
            mock.patch.dict(profile_env.os.environ, {"EFFIGY_MANAGED_HEADLESS": ""}),
            mock.patch.object(profile_env, "process_start_token", return_value="test-start"),
        ):
            self.addCleanup(patcher.stop)
            patcher.start()

    def test_headless_forwards_the_flag_follows_the_run_and_stops_the_stack(self) -> None:
        self.patch_terminal(False)
        tui = mock.Mock(**{"wait.return_value": 0})
        down = mock.Mock(**{"wait.return_value": 0})
        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env, "vault_status") as vault, \
             mock.patch.object(profile_env.subprocess, "Popen", side_effect=[tui, down]) as popen:
            code = profile_env.run_dev(Path(repo), "hybrid", "dev:hybrid:tui", ("--headless",))
        self.assertEqual(code, 0)
        self.assertEqual(popen.call_args_list[0].args[0][-2:], ["dev:hybrid:tui", "--headless"])
        self.assertEqual(popen.call_args_list[1].args[0][2:4], ["_down_child", "--repo"])
        vault.assert_not_called()  # no terminal: Effigy resolves the vault or refuses itself

    def test_headless_from_a_terminal_still_unlocks_the_vault_first(self) -> None:
        self.patch_terminal(True)
        with mock.patch.object(profile_env, "ensure_vault_unlocked", return_value=5) as unlock, \
             mock.patch.object(profile_env.subprocess, "Popen") as popen:
            self.assertEqual(profile_env.run_dev(Path("/repo"), "hybrid", "dev:hybrid:tui", ("--headless",)), 5)
        unlock.assert_called_once()
        popen.assert_not_called()

    def test_headless_run_reports_a_recorded_failure_after_a_clean_stop(self) -> None:
        self.patch_terminal(False)
        with tempfile.TemporaryDirectory() as repo:

            class Tui:
                pid = 424242

                def wait(self):
                    profile_env.record_startup_failure(Path(repo), "hybrid", 3)
                    return 0

            with mock.patch.object(profile_env.subprocess, "Popen", return_value=Tui()) as popen, \
                 mock.patch.object(profile_env.subprocess, "run", return_value=completed()):
                code = profile_env.run_dev(Path(repo), "hybrid", "dev:hybrid:tui", ("--headless",))
        self.assertEqual(code, 3)
        self.assertEqual(popen.call_args_list[0].kwargs["env"][profile_env.SESSION_HEADLESS_ENV], "1")

    def test_interactive_quit_keeps_the_runs_own_exit_code(self) -> None:
        self.patch_terminal(True)
        with tempfile.TemporaryDirectory() as repo:

            class Tui:
                pid = 424242

                def wait(self):
                    profile_env.record_startup_failure(Path(repo), "hybrid", 3)
                    return 0

            with mock.patch.object(profile_env, "ensure_vault_unlocked", return_value=0), \
                 mock.patch.object(profile_env.subprocess, "Popen", return_value=Tui()) as popen, \
                 mock.patch.object(profile_env.subprocess, "run", return_value=completed()):
                code = profile_env.run_dev(Path(repo), "hybrid", "dev:hybrid:tui")
        self.assertEqual(code, 0)
        self.assertNotIn(profile_env.SESSION_HEADLESS_ENV, popen.call_args_list[0].kwargs["env"])

    def test_a_stale_failure_marker_does_not_fail_the_next_clean_run(self) -> None:
        self.patch_terminal(False)
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            profile_env.record_startup_failure(root, "hybrid", 3)
            tui = mock.Mock(**{"wait.return_value": 0})
            with mock.patch.object(profile_env.subprocess, "Popen", return_value=tui), \
                 mock.patch.object(profile_env.subprocess, "run", return_value=completed()):
                code = profile_env.run_dev(root, "hybrid", "dev:hybrid:tui", ("--headless",))
            self.assertEqual(code, 0)
            self.assertEqual(profile_env.startup_failure(root, "hybrid"), 0)

    def test_detach_clears_a_stale_failure_marker(self) -> None:
        self.patch_terminal(False)
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            profile_env.record_startup_failure(root, "hybrid", 3)
            with mock.patch.object(profile_env.subprocess, "run", return_value=completed()):
                self.assertEqual(profile_env.run_dev(root, "hybrid", "dev:hybrid:tui", ("--detach",)), 0)
            self.assertEqual(profile_env.startup_failure(root, "hybrid"), 0)

    def test_the_environment_flag_selects_headless_without_a_terminal(self) -> None:
        self.patch_terminal(False)
        tui = mock.Mock(**{"wait.return_value": 0})
        down = mock.Mock(**{"wait.return_value": 0})
        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.dict(profile_env.os.environ, {"EFFIGY_MANAGED_HEADLESS": "1"}), \
             mock.patch.object(profile_env.subprocess, "Popen", side_effect=[tui, down]) as popen:
            self.assertEqual(profile_env.run_dev(Path(repo), "hybrid", "dev:hybrid:tui"), 0)
        self.assertEqual(popen.call_count, 2)

    def test_a_plain_run_without_a_terminal_refuses_before_anything_starts(self) -> None:
        self.patch_terminal(False)
        with mock.patch.object(profile_env.subprocess, "Popen") as popen, \
             mock.patch.object(profile_env.subprocess, "run") as run, \
             mock.patch.object(profile_env.sys, "stderr") as stderr:
            code = profile_env.run_dev(Path("/repo"), "hybrid", "dev:hybrid:tui")
        self.assertEqual(code, 2)
        popen.assert_not_called()
        run.assert_not_called()  # nothing started and nothing stopped
        message = "".join(call.args[0] for call in stderr.write.call_args_list)
        self.assertIn("--headless", message)
        self.assertIn("--detach", message)

    def test_detach_forwards_the_flag_and_leaves_the_stack_running(self) -> None:
        self.patch_terminal(False)
        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "run", return_value=completed()) as run:
            self.assertEqual(profile_env.run_dev(Path(repo), "hybrid", "dev:hybrid:tui", ("--detach",)), 0)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][-2:], ["dev:hybrid:tui", "--detach"])

    def test_a_detach_that_fails_to_start_stops_what_it_started(self) -> None:
        self.patch_terminal(False)
        down = mock.Mock(**{"wait.return_value": 0})
        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "run", side_effect=[completed(3), completed()]) as run, \
             mock.patch.object(profile_env.subprocess, "Popen", return_value=down) as popen:
            self.assertEqual(profile_env.run_dev(Path(repo), "hybrid", "dev:hybrid:tui", ("--detach",)), 3)
        stops = [call.args[0][3:] for call in run.call_args_list[1:]]
        self.assertEqual(stops, [["dev:hybrid:tui", "stop"]])
        self.assertEqual(popen.call_args.args[0][2:4], ["_down_child", "--repo"])

    def test_stop_ends_the_run_then_the_profile(self) -> None:
        self.patch_terminal(False)
        down = mock.Mock(**{"wait.return_value": 0})
        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "run", return_value=completed()) as run, \
             mock.patch.object(profile_env.subprocess, "Popen", return_value=down) as popen:
            self.assertEqual(profile_env.run_dev(Path(repo), "hybrid", "dev:hybrid:tui", ("stop",)), 0)
        self.assertEqual(run.call_args.args[0][3:], ["dev:hybrid:tui", "stop"])
        self.assertEqual(popen.call_args.args[0][2:4], ["_down_child", "--repo"])

    def test_stop_without_a_live_run_still_stops_the_profile(self) -> None:
        self.patch_terminal(False)
        down = mock.Mock(**{"wait.return_value": 0})
        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "run", return_value=completed(1, err="no live run")), \
             mock.patch.object(profile_env.subprocess, "Popen", return_value=down) as popen:
            self.assertEqual(profile_env.stop_stack(Path(repo), "hybrid", "dev:hybrid:tui"), 0)
        self.assertEqual(popen.call_args.args[0][2:4], ["_down_child", "--repo"])

    def test_stop_runs_down_once_and_surfaces_its_failure(self) -> None:
        # No blanket retry: the owning stop runs `down` exactly once, and a
        # failed teardown (for example a gate timeout) is its exit code.
        self.patch_terminal(False)
        down = mock.Mock(**{"wait.return_value": 1})
        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env.subprocess, "run", return_value=completed()) as run, \
             mock.patch.object(profile_env.subprocess, "Popen", return_value=down) as popen:
            self.assertEqual(profile_env.stop_stack(Path(repo), "hybrid", "dev:hybrid:tui"), 1)
        run.assert_called_once()
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0][2:4], ["_down_child", "--repo"])

    def test_status_and_logs_pass_through_to_the_run(self) -> None:
        self.patch_terminal(False)
        for control, extra in (("status", ("status",)), ("logs", ("logs", "api", "--follow"))):
            with mock.patch.object(profile_env.subprocess, "run", return_value=completed(0)) as run:
                profile_env.run_dev(Path("/repo"), "hybrid", "dev:hybrid:tui", extra)
            self.assertEqual(run.call_args.args[0][3:], ["dev:hybrid:tui", *extra], control)

    def test_conflicting_front_ends_refuse(self) -> None:
        self.patch_terminal(False)
        for extra in (("--headless", "--detach"), ("--detach", "stop")):
            with self.assertRaisesRegex(profile_env.ProfileError, "use one of"):
                profile_env.run_dev(Path("/repo"), "hybrid", "dev:hybrid:tui", extra)


class DevCommandLineTest(unittest.TestCase):
    """What `effigy dev ...` hands the helper reaches `run_dev` intact."""

    def run_main(self, *argv: str) -> mock.Mock:
        with mock.patch.object(profile_env, "repo_root", return_value=Path("/repo")), \
             mock.patch.object(profile_env, "run_dev", return_value=0) as run_dev:
            self.assertEqual(profile_env.main(["dev", "hybrid", "--tui", "dev:hybrid:tui", *argv]), 0)
        return run_dev

    def test_a_plain_run_has_no_extra_arguments(self) -> None:
        run_dev = self.run_main()
        run_dev.assert_called_once_with(Path("/repo"), "hybrid", "dev:hybrid:tui", ())

    def test_flags_and_controls_arrive_in_order(self) -> None:
        for extra in (("--headless",), ("--detach",), ("stop",), ("status",), ("logs", "api", "--follow")):
            run_dev = self.run_main(*extra)
            self.assertEqual(run_dev.call_args.args[3], extra)

    def test_other_commands_refuse_leftovers(self) -> None:
        with mock.patch.object(profile_env, "repo_root", return_value=Path("/repo")), \
             self.assertRaises(SystemExit):
            profile_env.main(["bootstrap", "hybrid", "--headless"])


class VaultUnlockTest(unittest.TestCase):
    def setUp(self) -> None:
        for patcher in (
            mock.patch.object(profile_env.sys.stdin, "isatty", return_value=True),
            mock.patch.object(profile_env.sys.stdout, "isatty", return_value=True),
            mock.patch.object(profile_env.signal, "signal"),
            mock.patch.object(profile_env, "process_start_token", return_value="test-start"),
        ):
            self.addCleanup(patcher.stop)
            patcher.start()

    def test_locked_vault_unlocks_before_the_tui(self) -> None:
        order = []
        tui = mock.Mock(**{"wait.return_value": 0})
        with tempfile.TemporaryDirectory() as repo, \
             mock.patch.object(profile_env, "vault_status", return_value="locked"), \
             mock.patch.object(profile_env.subprocess, "Popen", side_effect=lambda *a, **k: order.append("tui") or tui), \
             mock.patch.object(profile_env.subprocess, "run", side_effect=lambda argv, **k: order.append(argv[3:]) or mock.Mock(returncode=0)):
            self.assertEqual(profile_env.run_dev(Path(repo), "hybrid", "dev:hybrid:tui"), 0)
        self.assertEqual(order[0], ["secrets", "unlock"])
        self.assertEqual(order[1], "tui")

    def test_failed_unlock_never_opens_the_tui(self) -> None:
        with mock.patch.object(profile_env, "vault_status", return_value="locked"), \
             mock.patch.object(profile_env.subprocess, "Popen") as popen, \
             mock.patch.object(profile_env.subprocess, "run", return_value=mock.Mock(returncode=1)):
            self.assertEqual(profile_env.run_dev(Path("/repo"), "hybrid", "dev:hybrid:tui"), 1)
        popen.assert_not_called()

    def test_unlocked_or_unknown_vault_skips_unlock(self) -> None:
        for state in ("unlocked", None):
            with mock.patch.object(profile_env, "vault_status", return_value=state):
                with mock.patch.object(profile_env.subprocess, "run") as run:
                    self.assertEqual(profile_env.ensure_vault_unlocked(Path("/repo")), 0)
                run.assert_not_called()


class HostProcessLogTest(unittest.TestCase):
    def test_finds_the_newest_log_one_level_down(self) -> None:
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo) / ".effigy" / "runtime" / "host-processes" / "hybrid"
            older = root / "gen-a" / "api.log"
            newer = root / "gen-b" / "api.log"
            for path, age in ((older, 100), (newer, 10)):
                path.parent.mkdir(parents=True)
                path.write_text("x")
                os.utime(path, (1_000_000 - age, 1_000_000 - age))
            self.assertEqual(profile_env.host_process_log(Path(repo), "hybrid", "api"), newer)
            self.assertIsNone(profile_env.host_process_log(Path(repo), "hybrid", "jobs"))

    def test_temp_trees_that_vanish_mid_walk_do_not_crash_the_follower(self) -> None:
        """Regression: a recursive walk raced Effigy's per-process temp dirs.

        The headless `jobs` and `api` panes died with FileNotFoundError while
        a Rust build created and removed entries under `tmp/<process>/`.
        """
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo) / ".effigy" / "runtime" / "host-processes" / "hybrid"
            log = root / "effigy" / "api.log"
            log.parent.mkdir(parents=True)
            log.write_text("x")
            vanishing = root / "effigy" / "tmp" / "api" / "gen"
            vanishing.mkdir(parents=True)
            real_stat = Path.stat

            def flaky(self, *args, **kwargs):
                if "tmp" in self.parts:
                    raise FileNotFoundError(self)
                return real_stat(self, *args, **kwargs)

            with mock.patch.object(Path, "stat", flaky):
                self.assertEqual(profile_env.host_process_log(Path(repo), "hybrid", "api"), log)


class FollowLogTest(unittest.TestCase):
    def test_streams_only_output_written_after_the_tab_opens(self) -> None:
        import io
        import tempfile

        class Stop(Exception):
            pass

        with tempfile.TemporaryDirectory() as repo:
            log = Path(repo, ".effigy/runtime/host-processes/hybrid/effigy/api.log")
            log.parent.mkdir(parents=True)
            log.write_text("previous run\n")
            out = io.StringIO()
            appends = iter(["   Compiling api\n"])

            def sleep(_):
                try:
                    with log.open("a") as handle:
                        handle.write(next(appends))
                except StopIteration:
                    raise Stop

            with self.assertRaises(Stop):
                profile_env.follow_log(Path(repo), "hybrid", "api", out=out, sleep=sleep)
            self.assertEqual(out.getvalue(), "   Compiling api\n")

    def test_waits_for_a_process_that_has_not_started(self) -> None:
        import io
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            out = io.StringIO()
            profile_env.follow_log(Path(repo), "hybrid", "jobs", out=out, forever=False)
            self.assertIn("waiting for `jobs`", out.getvalue())

    def _drive_follow(self, repo: str, process: str, steps: list) -> str:
        """Run follow_log while each sleep call applies the next mutation."""
        import io

        class Stop(Exception):
            pass

        out = io.StringIO()
        pending = iter(steps)

        def sleep(_):
            try:
                mutation = next(pending)
            except StopIteration:
                raise Stop
            mutation()

        with self.assertRaises(Stop):
            profile_env.follow_log(Path(repo), "hybrid", process, out=out, sleep=sleep)
        return out.getvalue()

    def _process_log(self, repo: str, process: str = "api") -> Path:
        log = Path(repo, ".effigy/runtime/host-processes/hybrid/effigy", f"{process}.log")
        log.parent.mkdir(parents=True)
        return log

    def test_normal_appends_stream_without_repeating_old_bytes(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            log = self._process_log(repo)
            log.write_text("previous run\n")
            text = self._drive_follow(repo, "api", [
                lambda: log.write_text("previous run\n   Compiling api\n"),
                lambda: log.write_text("previous run\n   Compiling api\n    Finished\n"),
            ])
            self.assertEqual(text, "   Compiling api\n    Finished\n")
            self.assertNotIn("previous run", text)

    def test_observed_shrink_restarts_from_zero_with_one_marker(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            log = self._process_log(repo)
            log.write_bytes(b"old-generation-bytes")
            marker = profile_env.LOG_RESTART_MARKER
            text = self._drive_follow(repo, "api", [
                lambda: log.write_bytes(b"new\n"),
                lambda: None,
            ])
            self.assertEqual(text, marker + "new\n")
            self.assertNotIn("old-generation", text)

    def test_inode_replacement_reads_new_file_from_zero(self) -> None:
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            log = self._process_log(repo)
            log.write_bytes(b"old-bytes-01234567")
            new_content = b"NEW-LOG-CONTENT-0123456789"
            self.assertGreaterEqual(len(new_content), 18)

            def quarantine_and_replace() -> None:
                staged = log.with_name("api.log.staged")
                staged.write_bytes(new_content)
                os.replace(staged, log)

            marker = profile_env.LOG_RESTART_MARKER
            text = self._drive_follow(repo, "api", [quarantine_and_replace, lambda: None])
            # Without identity tracking the follower would seek to the saved
            # offset inside the new file and emit only its tail.
            self.assertEqual(text, marker + new_content.decode())
            self.assertNotIn("old-bytes", text)

    def test_replacement_between_stat_and_open_reads_new_bytes(self) -> None:
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            log = self._process_log(repo)
            log.write_bytes(b"old-bytes-01234567")
            new_content = b"cutover-bytes-here!!"
            real_open = Path.open
            swapped: list[bool] = []

            def swapping_open(self, *args, **kwargs):
                if not swapped and Path(self) == log:
                    swapped.append(True)
                    staged = log.with_name("api.log.staged")
                    staged.write_bytes(new_content)
                    os.replace(staged, log)
                return real_open(self, *args, **kwargs)

            import io
            out = io.StringIO()
            with mock.patch.object(Path, "open", swapping_open):
                profile_env.follow_log(Path(repo), "hybrid", "api", out=out, forever=False)
            self.assertTrue(swapped)
            self.assertEqual(out.getvalue(), profile_env.LOG_RESTART_MARKER + new_content.decode())

    def test_stale_descriptor_after_path_cutover_is_never_read(self) -> None:
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            log = self._process_log(repo)
            old_content = b"old-generation-000"
            new_content = b"new-generation-11111"
            log.write_bytes(old_content)
            saved = log.with_name("api.log.saved")
            real_fstat = os.fstat
            faked: list[bool] = []

            def fstat_once(fd):
                # First descriptor check reports the pre-cutover inode
                # the open actually raced, exactly the stale-descriptor
                # case: the path already shows the new file.
                if not faked:
                    faked.append(True)
                    return os.stat(saved)
                return real_fstat(fd)

            def cutover() -> None:
                os.rename(log, saved)
                staged = log.with_name("api.log.staged")
                staged.write_bytes(new_content)
                os.replace(staged, log)

            marker = profile_env.LOG_RESTART_MARKER
            with mock.patch.object(os, "fstat", fstat_once):
                text = self._drive_follow(repo, "api", [cutover, lambda: None])
            self.assertTrue(faked)
            # The poll that saw the new path announced the cutover, then
            # opened the pre-cutover descriptor: its bytes must never be
            # emitted, and the next poll must not add a second marker.
            self.assertEqual(text, marker + new_content.decode())
            self.assertNotIn("old-generation", text)

    def test_second_cutover_between_stat_and_open_emits_no_second_marker(self) -> None:
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            log = self._process_log(repo)
            log.write_bytes(b"old-generation-000")
            first = b"first-generation-aa"
            second = b"second-generation-cc"
            real_open = Path.open
            armed: list[bool] = []

            def swapping_open(self, *args, **kwargs):
                if armed:
                    armed.pop()
                    staged = log.with_name("api.log.staged")
                    staged.write_bytes(second)
                    os.replace(staged, log)
                return real_open(self, *args, **kwargs)

            def cut_twice() -> None:
                staged = log.with_name("api.log.staged")
                staged.write_bytes(first)
                os.replace(staged, log)
                armed.append(True)

            marker = profile_env.LOG_RESTART_MARKER
            with mock.patch.object(Path, "open", swapping_open):
                text = self._drive_follow(repo, "api", [cut_twice, lambda: None])
            self.assertEqual(text, marker + second.decode())
            self.assertNotIn("first-generation", text)

    def test_split_utf8_code_point_decodes_without_replacement(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            log = self._process_log(repo)
            log.write_bytes(b"")
            text = self._drive_follow(repo, "api", [
                lambda: log.write_bytes(b"\xf0\x9f"),
                lambda: log.write_bytes(b"\xf0\x9f\x98\x80"),
            ])
            self.assertEqual(text, "\U0001F600")
            self.assertNotIn("\ufffd", text)

    def test_truly_invalid_bytes_keep_replace_behavior(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            log = self._process_log(repo)
            log.write_bytes(b"")
            text = self._drive_follow(repo, "api", [
                lambda: log.write_bytes(b"\xff\n"),
            ])
            self.assertEqual(text, "\ufffd\n")

    def test_exactly_one_marker_per_cutover(self) -> None:
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            log = self._process_log(repo)
            log.write_bytes(b"generation-one-bytes")

            def replace_with(content: bytes):
                def mutate() -> None:
                    staged = log.with_name("api.log.staged")
                    staged.write_bytes(content)
                    os.replace(staged, log)
                return mutate

            marker = profile_env.LOG_RESTART_MARKER
            text = self._drive_follow(repo, "api", [
                replace_with(b"second-generation!!"),
                lambda: None,
                lambda: None,
                replace_with(b"third-generation!!!"),
                lambda: None,
            ])
            self.assertEqual(text.count(marker), 2)
            self.assertEqual(
                text,
                marker + "second-generation!!" + marker + "third-generation!!!",
            )

    def test_same_inode_truncate_and_fast_regrow_documents_detection_limit(self) -> None:
        """Expose the variant size/inode tracking cannot distinguish.

        An in-place truncate followed by a fast append that regrows past the
        saved offset, all under the same inode between two polls, looks like
        a plain append.  This needs an explicit generation/cutover signal;
        Effigy quarantines under a new inode, so the identity rule above
        covers the selected cutover and this test pins the boundary.
        """
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            log = self._process_log(repo)
            log.write_bytes(b"0123456789ABCDEF")
            regrown = b"NEW-CONTENT-REGROWN!"
            self.assertGreater(len(regrown), 16)

            def truncate_and_regrow() -> None:
                with log.open("r+b") as handle:
                    handle.seek(0)
                    handle.truncate(0)
                    handle.write(regrown)

            text = self._drive_follow(repo, "api", [truncate_and_regrow])
            self.assertNotIn(profile_env.LOG_RESTART_MARKER, text)
            self.assertEqual(text, regrown[16:].decode())


def _dead_pid() -> int:
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    return proc.pid


def _sleeping_pid(test: unittest.TestCase) -> subprocess.Popen:
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])

    def stop(proc: subprocess.Popen = proc) -> None:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    test.addCleanup(stop)
    return proc


class TeardownOwnerRecordTest(unittest.TestCase):
    def test_owner_and_result_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            self.assertIsNone(profile_env.read_teardown_owner(root, "hybrid"))
            self.assertTrue(profile_env.write_teardown_owner(root, "hybrid", 4242, "tok-a", "start-a", "running"))
            self.assertEqual(
                profile_env.read_teardown_owner(root, "hybrid"),
                {"pid": 4242, "token": "tok-a", "pid_start": "start-a", "state": "running",
                 "down_pid": None, "down_pid_start": None, "down_started": False, "publish_failed": False,
                 "headless": False, "failed_code": 0},
            )
            self.assertIsNone(profile_env.read_teardown_result(root, "hybrid", "tok-a"))
            self.assertTrue(profile_env.write_teardown_result(root, "hybrid", "tok-a", 5))
            self.assertEqual(profile_env.read_teardown_result(root, "hybrid", "tok-a"), 5)
            self.assertIsNone(profile_env.read_teardown_result(root, "hybrid", "tok-b"))
            profile_env.clear_teardown_owner_if_token(root, "hybrid", "tok-b")
            self.assertIsNotNone(profile_env.read_teardown_owner(root, "hybrid"))
            profile_env.clear_teardown_owner_if_token(root, "hybrid", "tok-a")
            self.assertIsNone(profile_env.read_teardown_owner(root, "hybrid"))

    def test_malformed_owner_reads_as_no_owner(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            path = profile_env.teardown_owner_path(root, "hybrid")
            path.parent.mkdir(parents=True)
            for body in ("not json", "{}", '{"pid": "x", "token": "t", "state": "running"}',
                         '{"pid": 1, "token": "t", "state": "done"}'):
                path.write_text(body)
                self.assertIsNone(profile_env.read_teardown_owner(root, "hybrid"), body)

    def test_dead_pid_is_not_a_live_owner(self) -> None:
        owner = {"pid": _dead_pid(), "token": "t", "pid_start": "anything", "state": "running"}
        with mock.patch.object(profile_env, "process_start_token", return_value="anything"):
            self.assertFalse(profile_env._owner_is_live(owner))

    def test_reused_pid_is_not_a_live_owner(self) -> None:
        pid = _sleeping_pid(self).pid
        owner = {"pid": pid, "token": "t", "pid_start": "old-process-start", "state": "running"}
        with mock.patch.object(profile_env, "process_start_token", return_value="new-process-start"):
            self.assertFalse(profile_env._owner_is_live(owner))
        with mock.patch.object(profile_env, "process_start_token", return_value="old-process-start"):
            self.assertTrue(profile_env._owner_is_live(owner))

    def test_owner_without_a_fingerprint_is_never_live(self) -> None:
        pid = _sleeping_pid(self).pid
        owner = {"pid": pid, "token": "t", "pid_start": None, "state": "running"}
        with mock.patch.object(profile_env, "process_start_token", return_value="real-start"):
            self.assertFalse(profile_env._owner_is_live(owner))

    def test_claim_requires_a_fingerprint_and_a_verified_record(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            with mock.patch.object(profile_env, "process_start_token", return_value=None):
                with self.assertRaisesRegex(profile_env.ProfileError, "fingerprint"):
                    profile_env.claim_teardown_ownership(root, "hybrid")
            with mock.patch.object(profile_env, "process_start_token", return_value="start"), \
                 mock.patch.object(profile_env, "write_teardown_owner", return_value=False):
                with self.assertRaisesRegex(profile_env.ProfileError, "could not record"):
                    profile_env.claim_teardown_ownership(root, "hybrid")

    def test_record_lock_excludes_a_concurrent_claim(self) -> None:
        import threading
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            outcome: list = []

            def claim() -> None:
                try:
                    outcome.append(profile_env.claim_teardown_ownership(root, "hybrid"))
                except Exception as error:  # noqa: BLE001 - asserted below
                    outcome.append(error)

            with profile_env.record_lock(root, "hybrid"):
                thread = threading.Thread(target=claim)
                thread.start()
                thread.join(timeout=0.5)
                self.assertTrue(thread.is_alive(), "claim must wait for the record lock")
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(len(outcome), 1)
            self.assertNotIsInstance(outcome[0], Exception)
            token, _pid_start = outcome[0]
            self.assertEqual(profile_env.read_teardown_owner(root, "hybrid")["token"], token)

    def test_detached_claim_waits_for_the_inflight_teardown(self) -> None:
        import threading
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            sleeper = _sleeping_pid(self)
            profile_env.write_teardown_owner(
                root, "hybrid", _dead_pid(), "tok-old", "start", "teardown",
                down_pid=sleeper.pid, down_pid_start=None, down_started=True,
            )
            outcome: list = []

            def record_detached() -> None:
                try:
                    outcome.append(profile_env.record_detached_run(root, "hybrid"))
                except Exception as error:  # noqa: BLE001 - asserted below
                    outcome.append(error)

            thread = threading.Thread(target=record_detached)
            thread.start()
            thread.join(timeout=0.5)
            self.assertTrue(thread.is_alive(), "detached claim must wait for the in-flight teardown")
            self.assertEqual(profile_env.read_teardown_owner(root, "hybrid")["token"], "tok-old")
            sleeper.kill()
            sleeper.wait()
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(len(outcome), 1)
            self.assertNotIsInstance(outcome[0], Exception)
            owner = profile_env.read_teardown_owner(root, "hybrid")
            self.assertEqual(owner["state"], "detached")
            self.assertNotEqual(owner["token"], "tok-old")

    def test_claim_preserves_the_previous_runs_results(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            self.assertTrue(profile_env.publish_teardown_result(root, "hybrid", "tok-old", 5))
            self.assertTrue(profile_env.publish_teardown_result(root, "hybrid", "tok-old#down", 5))
            profile_env.record_detached_run(root, "hybrid")
            self.assertEqual(profile_env.read_teardown_result(root, "hybrid", "tok-old"), 5)
            self.assertEqual(profile_env.read_teardown_result(root, "hybrid", "tok-old#down"), 5)

    def test_clear_ownership_forgets_owner_and_result(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            profile_env.write_teardown_owner(root, "hybrid", 4242, "tok", None, "running")
            profile_env.write_teardown_result(root, "hybrid", "tok", 0)
            profile_env.clear_teardown_ownership(root, "hybrid")
            self.assertIsNone(profile_env.read_teardown_owner(root, "hybrid"))
            self.assertIsNone(profile_env.read_teardown_result(root, "hybrid", "tok"))


class TeardownStopOwnershipTest(unittest.TestCase):
    """Explicit stop joins a live wrapper, or takes over when there is none."""

    def test_dead_owner_stop_takes_over_and_runs_down_once(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            profile_env.write_teardown_owner(root, "hybrid", _dead_pid(), "tok-dead", "start", "running")
            down = mock.Mock(**{"wait.return_value": 0})
            with mock.patch.object(profile_env, "process_start_token", return_value="start"), \
                 mock.patch.object(profile_env.subprocess, "run", return_value=completed()) as run, \
                 mock.patch.object(profile_env.subprocess, "Popen", return_value=down) as popen:
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 0)
            run.assert_called_once()
            popen.assert_called_once()
            self.assertEqual(popen.call_args.args[0][2:4], ["_down_child", "--repo"])
            self.assertEqual(profile_env.read_teardown_result(root, "hybrid", "tok-dead"), 0)
            self.assertIsNone(profile_env.read_takeover_claim(root, "hybrid"))

    def test_reused_pid_owner_stop_takes_over(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            profile_env.write_teardown_owner(root, "hybrid", _sleeping_pid(self).pid, "tok-reused", "old-start", "running")
            down = mock.Mock(**{"wait.return_value": 7})
            with mock.patch.object(profile_env, "process_start_token", return_value="new-start"), \
                 mock.patch.object(profile_env.subprocess, "run", return_value=completed()) as run, \
                 mock.patch.object(profile_env.subprocess, "Popen", return_value=down):
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 7)
            run.assert_called_once()

    def test_replacement_run_is_neither_joined_nor_torn_down(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            pid = _sleeping_pid(self).pid
            profile_env.write_teardown_owner(root, "hybrid", pid, "tok-old", "start", "running")

            def managed_stop(*_args, **_kwargs):
                profile_env.write_teardown_owner(root, "hybrid", pid, "tok-new", "start", "running")
                return completed()

            with mock.patch.object(profile_env, "process_start_token", return_value="start"), \
                 mock.patch.object(profile_env.subprocess, "run", side_effect=managed_stop) as run:
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 0)
            run.assert_called_once()  # the managed stop only; no second `down`

    def test_owner_dying_during_join_stop_takes_over(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            sleeper = _sleeping_pid(self)
            pid = sleeper.pid
            profile_env.write_teardown_owner(root, "hybrid", pid, "tok-lost", "start", "running")

            def fake_run(*_args, **_kwargs):
                sleeper.kill()
                sleeper.wait()
                return completed()

            down = mock.Mock(**{"wait.return_value": 0})
            with mock.patch.object(profile_env, "process_start_token", return_value="start"), \
                 mock.patch.object(profile_env.subprocess, "run", side_effect=fake_run) as run, \
                 mock.patch.object(profile_env.subprocess, "Popen", return_value=down) as popen:
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 0)
            run.assert_called_once()
            popen.assert_called_once()
            self.assertEqual(popen.call_args.args[0][2:4], ["_down_child", "--repo"])

    def test_live_owner_that_never_finishes_surfaces_without_a_second_down(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            profile_env.write_teardown_owner(root, "hybrid", _sleeping_pid(self).pid, "tok-stuck", "start", "teardown")
            with mock.patch.object(profile_env, "process_start_token", return_value="start"), \
                 mock.patch.object(profile_env, "OWNER_JOIN_TIMEOUT_SECS", 0.15), \
                 mock.patch.object(profile_env, "OWNER_POLL_SECS", 0.02), \
                 mock.patch.object(profile_env.subprocess, "run", return_value=completed()) as run:
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 1)
            run.assert_called_once()

    def test_replacement_appearing_when_stop_saw_no_owner_is_left_alone(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            pid = _sleeping_pid(self).pid

            def managed_stop(*_args, **_kwargs):
                profile_env.write_teardown_owner(root, "hybrid", pid, "tok-new", "start", "running")
                return completed()

            with mock.patch.object(profile_env, "process_start_token", return_value="start"), \
                 mock.patch.object(profile_env.subprocess, "run", side_effect=managed_stop) as run, \
                 mock.patch.object(profile_env.subprocess, "Popen") as popen:
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 0)
            run.assert_called_once()
            popen.assert_not_called()

    def test_failed_takeover_election_surfaces_without_running_down(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            with mock.patch.object(profile_env, "elect_takeover", side_effect=profile_env.ProfileError("no claim")), \
                 mock.patch.object(profile_env.subprocess, "run", return_value=completed()) as run, \
                 mock.patch.object(profile_env.subprocess, "Popen") as popen:
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 1)
            run.assert_called_once()
            popen.assert_not_called()

    def _headless_patches(self):
        return (
            mock.patch.object(profile_env.sys.stdin, "isatty", return_value=False),
            mock.patch.object(profile_env.sys.stdout, "isatty", return_value=False),
            mock.patch.object(profile_env.signal, "signal"),
            mock.patch.object(profile_env, "process_start_token", return_value="test-start"),
            mock.patch.dict(profile_env.os.environ, {"EFFIGY_MANAGED_HEADLESS": ""}),
        )

    def test_wrapper_replaced_mid_run_skips_its_teardown(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)

            class Tui:
                def wait(self):
                    profile_env.write_teardown_owner(root, "hybrid", os.getpid(), "tok-new", "test-start", "running")
                    return 4

            down = mock.Mock(**{"wait.return_value": 0})
            patches = self._headless_patches()
            for patcher in patches:
                patcher.start()
                self.addCleanup(patcher.stop)
            with mock.patch.object(profile_env.subprocess, "Popen", side_effect=[Tui(), down]) as popen:
                self.assertEqual(profile_env.run_dev(root, "hybrid", "dev:hybrid:tui", ("--headless",)), 4)
            popen.assert_called_once()  # the child only: no `down` for the replacement's stack

    def test_wrapper_surfaces_an_unpublishable_teardown_result(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            tui = mock.Mock(**{"wait.return_value": 0})
            down = mock.Mock(**{"wait.return_value": 0})
            patches = self._headless_patches()
            for patcher in patches:
                patcher.start()
                self.addCleanup(patcher.stop)
            with mock.patch.object(profile_env.subprocess, "Popen", side_effect=[tui, down]) as popen, \
                 mock.patch.object(profile_env, "write_teardown_result", return_value=False):
                with self.assertRaisesRegex(profile_env.ProfileError, "could not be recorded"):
                    profile_env.run_dev(root, "hybrid", "dev:hybrid:tui", ("--headless",))
            self.assertEqual(popen.call_count, 2)

    def test_joining_stop_surfaces_a_publication_failure_without_a_second_down(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            tui = mock.Mock(**{"wait.return_value": 0})
            down = mock.Mock(**{"wait.return_value": 0})
            patches = self._headless_patches()
            for patcher in patches:
                patcher.start()
                self.addCleanup(patcher.stop)
            with mock.patch.object(profile_env.subprocess, "Popen", side_effect=[tui, down]), \
                 mock.patch.object(profile_env, "write_teardown_result", return_value=False):
                with self.assertRaises(profile_env.ProfileError):
                    profile_env.run_dev(root, "hybrid", "dev:hybrid:tui", ("--headless",))
            owner = profile_env.read_teardown_owner(root, "hybrid")
            self.assertTrue(owner["publish_failed"])
            with mock.patch.object(profile_env.subprocess, "run", return_value=completed()), \
                 mock.patch.object(profile_env.subprocess, "Popen") as popen:
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 1)
            popen.assert_not_called()

    def test_detached_replacement_token_is_left_alone(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            profile_env.write_teardown_owner(root, "hybrid", 0, "tok-old-detached", None, "detached")

            def managed_stop(*_args, **_kwargs):
                profile_env.write_teardown_owner(root, "hybrid", 0, "tok-new-detached", None, "detached")
                return completed()

            with mock.patch.object(profile_env, "process_start_token", return_value="start"), \
                 mock.patch.object(profile_env.subprocess, "run", side_effect=managed_stop) as run, \
                 mock.patch.object(profile_env.subprocess, "Popen") as popen:
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 0)
            run.assert_called_once()
            popen.assert_not_called()

    def test_joiner_keeps_failed_start_through_death_and_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            sleeper = _sleeping_pid(self)
            profile_env.write_teardown_owner(
                root, "hybrid", sleeper.pid, "tok-old", "start", "running", headless=True,
            )

            def managed_stop(*args, **_kwargs):
                if args and args[0] and args[0][0] == "ps":
                    return completed()
                # The old wrapper snapshots its failed start under its own
                # token, starts down, dies; the shim publishes 0; a
                # replacement then claims the record and clears the marker.
                profile_env.record_startup_failure(root, "hybrid", 3)
                self.assertTrue(profile_env.write_failed_code(root, "hybrid", "tok-old", 3))
                profile_env.write_teardown_owner(
                    root, "hybrid", sleeper.pid, "tok-old", "start", "teardown",
                    down_started=True, headless=True, failed_code=3,
                )
                self.assertTrue(profile_env.publish_teardown_result(root, "hybrid", "tok-old#down", 0))
                sleeper.kill()
                sleeper.wait()
                profile_env.record_detached_run(root, "hybrid")
                self.assertEqual(profile_env.startup_failure(root, "hybrid"), 0)
                return completed()

            with mock.patch.object(profile_env, "process_start_token", return_value="start"), \
                 mock.patch.object(profile_env.subprocess, "run", side_effect=managed_stop) as run, \
                 mock.patch.object(profile_env.subprocess, "Popen") as popen:
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 3)
            effigy_calls = [c for c in run.call_args_list if c.args[0] and c.args[0][0] != "ps"]
            self.assertEqual(len(effigy_calls), 1)
            popen.assert_not_called()

    def test_election_winner_rechecks_the_completed_result(self) -> None:
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            profile_env.write_teardown_owner(root, "hybrid", _dead_pid(), "tok-run", "start", "running")
            real_elect = profile_env.elect_takeover

            def elect_after_first_winner(_repo, _container, run_token, **_kwargs):
                # The first stop completes (and clears its claim) between
                # this stop's result read and its election win.
                self.assertTrue(profile_env.publish_teardown_result(_repo, _container, run_token, 7))
                return real_elect(_repo, _container, run_token, **_kwargs)

            with mock.patch.object(profile_env, "process_start_token", return_value="start"), \
                 mock.patch.object(profile_env, "elect_takeover", side_effect=elect_after_first_winner), \
                 mock.patch.object(profile_env.subprocess, "run", return_value=completed()), \
                 mock.patch.object(profile_env.subprocess, "Popen") as popen:
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 7)
            popen.assert_not_called()
            self.assertIsNone(profile_env.read_takeover_claim(root, "hybrid"))

    def test_takeover_settles_an_unrecorded_down_by_observation(self) -> None:
        import threading
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            profile_env.write_teardown_owner(
                root, "hybrid", _dead_pid(), "tok-scan", "start", "teardown", down_started=True,
            )
            sleeper = subprocess.Popen([
                sys.executable, "-c", "import time; time.sleep(60)", str(root), "container hybrid down",
            ])
            self.addCleanup(lambda: sleeper.poll() is None and (sleeper.kill(), sleeper.wait()))
            threading.Timer(0.5, lambda: (sleeper.poll() is None and sleeper.kill(), sleeper.wait())).start()
            poll_at_down: list = []
            down = mock.Mock(**{"wait.return_value": 0})

            real_run = subprocess.run

            def fake_run(argv, **kwargs):
                if argv and argv[0] == "ps":
                    return real_run(argv, **kwargs)
                return completed()

            def fake_spawn(*_args, **_kwargs):
                poll_at_down.append(sleeper.poll())
                return down

            with mock.patch.object(profile_env, "process_start_token", return_value="start"), \
                 mock.patch.object(profile_env.subprocess, "run", side_effect=fake_run), \
                 mock.patch.object(profile_env, "spawn_down_child", side_effect=fake_spawn):
                self.assertEqual(profile_env.stop_stack(root, "hybrid", "dev:hybrid:tui"), 0)
            self.assertEqual(poll_at_down, [sleeper.poll()])
            self.assertIsNotNone(sleeper.poll())


class TeardownFixtureTest(unittest.TestCase):
    """Real wrapper and stop processes against a fake `effigy` on PATH.

    The fake records every call, holds `down` open behind a barrier file
    when asked, and ends its TUI run when a stop is requested -- the same
    shapes the real binary presents to `profile_env.py`.
    """

    FAKE_EFFIGY = '''#!__PYTHON__
import json, os, sys, time
from pathlib import Path
CONTROL = Path(__CONTROL__)
MODE = json.loads((CONTROL / "mode.json").read_text())
def record(args):
    with open(CONTROL / "calls.log", "a", encoding="utf-8") as handle:
        handle.write(" ".join(args) + "\\n")
args = sys.argv[1:]
if args[:1] == ["--repo"]:
    args = args[2:]
record(args)
if len(args) >= 2 and args[0] == "container" and args[-1] == "down":
    if MODE.get("down_barrier"):
        deadline = time.monotonic() + 60
        while not (CONTROL / "release-down").exists() and time.monotonic() < deadline:
            time.sleep(0.02)
    code = MODE.get("down_exit", 0)
    if code:
        print("down failed: gate timeout", file=sys.stderr, flush=True)
    record(["down-end"])
    sys.exit(code)
if args and args[-1] == "stop":
    (CONTROL / "stop-requested").write_text("1")
    sys.exit(0)
if "--detach" in args:
    (CONTROL / "detached").write_text("1")
    sys.exit(MODE.get("detach_exit", 0))
(CONTROL / "tui-ready").write_text(str(os.getpid()))
if MODE.get("fail_start"):
    marker = Path(os.environ["EFFIGY_PROFILE_REPO"]) / ".effigy" / "runtime" / "profile-session" / "hybrid.json"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(json.dumps({"code": MODE.get("fail_code", 3)}))
    sys.exit(MODE.get("tui_exit", 0))
while not (CONTROL / "stop-requested").exists() and not (CONTROL / "quit").exists():
    time.sleep(0.02)
sys.exit(MODE.get("tui_exit", 0))
'''

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.repo = root / "repo"
        self.repo.mkdir()
        self.control = root / "control"
        self.control.mkdir()
        bin_dir = root / "bin"
        bin_dir.mkdir()
        fake = bin_dir / "effigy"
        fake.write_text(
            self.FAKE_EFFIGY.replace("__PYTHON__", sys.executable).replace(
                "__CONTROL__", repr(str(self.control))
            ),
            encoding="utf-8",
        )
        fake.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "EFFIGY_PROFILE_REPO": str(self.repo),
            "EFFIGY_MANAGED_HEADLESS": "",
        }
        self.procs: list[subprocess.Popen] = []
        self.addCleanup(self._stop_leftovers)

    def _stop_leftovers(self) -> None:
        (self.control / "stop-requested").write_text("1")
        (self.control / "release-down").write_text("1")
        ready = self.control / "tui-ready"
        if ready.exists():
            try:
                os.kill(int(ready.read_text().strip()), signal.SIGKILL)
            except (OSError, ValueError):
                pass
        for proc in self.procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)

    def set_mode(self, **mode: object) -> None:
        import json
        (self.control / "mode.json").write_text(json.dumps(mode), encoding="utf-8")

    def start_dev(self, *extra: str, name: str = "wrapper") -> subprocess.Popen:
        out = open(self.control / f"{name}.out", "wb")
        self.addCleanup(out.close)
        script = str(Path(__file__).with_name("profile_env.py"))
        proc = subprocess.Popen(
            [sys.executable, script, "dev", "hybrid", "--tui", "dev:hybrid:tui", *extra],
            env=self.env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
        )
        self.procs.append(proc)
        return proc

    def wait_for(self, predicate, proc: subprocess.Popen | None = None, timeout: float = 20) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            if proc is not None and proc.poll() is not None:
                self.fail(f"process exited {proc.returncode} early:\n{self.output(proc)}")
            time.sleep(0.02)
        self.fail("timed out waiting for fixture condition")

    def output(self, proc: subprocess.Popen) -> str:
        for path in self.control.glob("*.out"):
            text = path.read_text(errors="replace")
            if text:
                return text
        return ""

    def calls(self) -> list[str]:
        log = self.control / "calls.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    def down_count(self) -> int:
        return sum(1 for line in self.calls() if line == "container hybrid down")

    def wait_exit(self, proc: subprocess.Popen, timeout: float = 20) -> int:
        return proc.wait(timeout=timeout)

    def test_explicit_stop_first_joins_the_wrapper_teardown(self) -> None:
        self.set_mode(down_barrier=True)
        wrapper = self.start_dev("--headless")
        self.wait_for(lambda: (self.control / "tui-ready").exists(), wrapper)
        stopper = self.start_dev("stop", name="stopper")
        self.wait_for(lambda: self.down_count() >= 1, stopper)
        self.assertIsNone(stopper.poll(), "stopper must join, not finish or tear down itself")
        (self.control / "release-down").write_text("1")
        self.assertEqual(self.wait_exit(wrapper), 0)
        self.assertEqual(self.wait_exit(stopper), 0)
        self.assertEqual(self.down_count(), 1)

    def test_wrapper_exit_first_explicit_stop_joins_the_teardown(self) -> None:
        self.set_mode(down_barrier=True)
        wrapper = self.start_dev("--headless")
        self.wait_for(lambda: (self.control / "tui-ready").exists(), wrapper)
        (self.control / "quit").write_text("1")
        self.wait_for(lambda: self.down_count() >= 1, wrapper)
        stopper = self.start_dev("stop", name="stopper")
        self.wait_for(lambda: (self.control / "stop-requested").exists(), stopper)
        time.sleep(0.3)
        self.assertIsNone(stopper.poll(), "stopper must join the open teardown")
        (self.control / "release-down").write_text("1")
        self.assertEqual(self.wait_exit(wrapper), 0)
        self.assertEqual(self.wait_exit(stopper), 0)
        self.assertEqual(self.down_count(), 1)

    def test_detached_explicit_stop_owns_the_teardown(self) -> None:
        self.set_mode()
        detached = self.start_dev("--detach", name="detach")
        self.assertEqual(self.wait_exit(detached), 0)
        self.assertEqual(self.down_count(), 0)
        detached_owner = profile_env.read_teardown_owner(self.repo, "hybrid")
        self.assertIsNotNone(detached_owner)
        self.assertEqual(detached_owner["state"], "detached")
        self.assertFalse(profile_env._owner_is_live(detached_owner))
        stopper = self.start_dev("stop", name="stopper")
        self.assertEqual(self.wait_exit(stopper), 0)
        self.assertEqual(self.down_count(), 1)

    def test_failed_start_wrapper_owns_teardown_and_keeps_the_marker(self) -> None:
        self.set_mode(fail_start=True, fail_code=3, down_barrier=True)
        wrapper = self.start_dev("--headless")
        self.wait_for(lambda: self.down_count() >= 1, wrapper)
        (self.control / "release-down").write_text("1")
        self.assertEqual(self.wait_exit(wrapper), 3)
        self.assertEqual(self.down_count(), 1)
        self.assertEqual(profile_env.startup_failure(self.repo, "hybrid"), 3)

    def test_wrapper_death_explicit_stop_takes_over(self) -> None:
        self.set_mode()
        wrapper = self.start_dev("--headless")
        self.wait_for(lambda: (self.control / "tui-ready").exists(), wrapper)
        wrapper.kill()
        wrapper.wait(timeout=10)
        stopper = self.start_dev("stop", name="stopper")
        self.assertEqual(self.wait_exit(stopper), 0)
        self.assertEqual(self.down_count(), 1)

    def test_teardown_failure_surfaces_from_wrapper_and_joining_stop(self) -> None:
        self.set_mode(down_barrier=True, down_exit=5)
        wrapper = self.start_dev("--headless")
        self.wait_for(lambda: (self.control / "tui-ready").exists(), wrapper)
        stopper = self.start_dev("stop", name="stopper")
        self.wait_for(lambda: self.down_count() >= 1, stopper)
        (self.control / "release-down").write_text("1")
        self.assertEqual(self.wait_exit(wrapper), 5)
        self.assertEqual(self.wait_exit(stopper), 5)
        self.assertEqual(self.down_count(), 1)
        self.assertIn("down failed", (self.control / "wrapper.out").read_text(errors="replace"))

    def test_concurrent_stops_of_a_detached_run_elect_one_teardown(self) -> None:
        self.set_mode(down_barrier=True)
        detached = self.start_dev("--detach", name="detach")
        self.assertEqual(self.wait_exit(detached), 0)
        stoppers = [self.start_dev("stop", name=f"stopper{i}") for i in range(2)]
        self.wait_for(lambda: self.down_count() >= 1, stoppers[0])
        time.sleep(0.5)
        for stopper in stoppers:
            self.assertIsNone(stopper.poll(), "one stop tears down, the other joins it")
        (self.control / "release-down").write_text("1")
        for stopper in stoppers:
            self.assertEqual(self.wait_exit(stopper), 0)
        self.assertEqual(self.down_count(), 1)

    def test_wrapper_killed_during_down_is_settled_before_takeover(self) -> None:
        self.set_mode(down_barrier=True)
        wrapper = self.start_dev("--headless")
        self.wait_for(lambda: (self.control / "tui-ready").exists(), wrapper)
        (self.control / "quit").write_text("1")
        self.wait_for(lambda: self.down_count() >= 1, wrapper)
        wrapper.kill()
        wrapper.wait(timeout=10)
        stopper = self.start_dev("stop", name="stopper")
        time.sleep(0.5)
        self.assertIsNone(stopper.poll(), "stopper must settle the in-flight down, not race it")
        self.assertEqual(self.down_count(), 1)
        (self.control / "release-down").write_text("1")
        # The shim publishes the killed wrapper's down outcome itself, so
        # the takeover propagates it instead of running a second `down`.
        self.assertEqual(self.wait_exit(stopper), 0)
        self.assertEqual(self.down_count(), 1)
        self.assertIn("down-end", self.calls())

    def test_wrapper_killed_during_a_failing_down_propagates_its_outcome(self) -> None:
        self.set_mode(down_barrier=True, down_exit=5)
        wrapper = self.start_dev("--headless")
        self.wait_for(lambda: (self.control / "tui-ready").exists(), wrapper)
        (self.control / "quit").write_text("1")
        self.wait_for(lambda: self.down_count() >= 1, wrapper)
        wrapper.kill()
        wrapper.wait(timeout=10)
        stopper = self.start_dev("stop", name="stopper")
        time.sleep(0.5)
        self.assertIsNone(stopper.poll())
        self.assertEqual(self.down_count(), 1)
        (self.control / "release-down").write_text("1")
        self.assertEqual(self.wait_exit(stopper), 5)
        self.assertEqual(self.down_count(), 1)

    def test_replacement_wrapper_claims_record_and_old_wrapper_skips_down(self) -> None:
        self.set_mode(down_barrier=True)
        first = self.start_dev("--headless", name="wrapper1")
        self.wait_for(lambda: (self.control / "tui-ready").exists(), first)
        self.wait_for(lambda: profile_env.read_teardown_owner(self.repo, "hybrid") is not None, first)
        first_token = profile_env.read_teardown_owner(self.repo, "hybrid")["token"]
        second = self.start_dev("--headless", name="wrapper2")
        self.wait_for(
            lambda: (profile_env.read_teardown_owner(self.repo, "hybrid") or {}).get("token") not in (None, first_token),
            second,
        )
        (self.control / "quit").write_text("1")
        self.wait_for(lambda: self.down_count() >= 1, second)
        (self.control / "release-down").write_text("1")
        self.assertEqual(self.wait_exit(first), 0)
        self.assertEqual(self.wait_exit(second), 0)
        self.assertEqual(self.down_count(), 1)

    def test_replacement_claim_waits_for_the_held_teardown(self) -> None:
        self.set_mode(down_barrier=True)
        first = self.start_dev("--headless", name="wrapper1")
        self.wait_for(lambda: (self.control / "tui-ready").exists(), first)
        self.wait_for(lambda: profile_env.read_teardown_owner(self.repo, "hybrid") is not None, first)
        first_token = profile_env.read_teardown_owner(self.repo, "hybrid")["token"]
        (self.control / "quit").write_text("1")
        self.wait_for(lambda: self.down_count() >= 1, first)
        second = self.start_dev("--headless", name="wrapper2")
        time.sleep(0.5)
        self.assertIsNone(second.poll())
        self.assertEqual(
            profile_env.read_teardown_owner(self.repo, "hybrid")["token"], first_token,
            "replacement claim must not overwrite while the old teardown is in flight",
        )
        (self.control / "release-down").write_text("1")
        self.wait_for(
            lambda: (profile_env.read_teardown_owner(self.repo, "hybrid") or {}).get("token") not in (None, first_token),
            second,
        )
        self.assertEqual(self.wait_exit(first), 0)
        self.assertEqual(self.wait_exit(second), 0)
        self.assertEqual(self.down_count(), 2)
        calls = self.calls()
        self.assertLess(calls.index("down-end"), len(calls) - 1 - calls[::-1].index("container hybrid down"))

    def test_killed_elected_stop_shim_outcome_reaches_the_joiner(self) -> None:
        self.set_mode(down_barrier=True, down_exit=5)
        detached = self.start_dev("--detach", name="detach")
        self.assertEqual(self.wait_exit(detached), 0)
        winner = self.start_dev("stop", name="winner")
        self.wait_for(lambda: self.down_count() >= 1, winner)
        winner.kill()
        winner.wait(timeout=10)
        joiner = self.start_dev("stop", name="joiner")
        time.sleep(0.5)
        self.assertIsNone(joiner.poll(), "joiner must settle the dead winner's shim, not race it")
        self.assertEqual(self.down_count(), 1)
        (self.control / "release-down").write_text("1")
        self.assertEqual(self.wait_exit(joiner), 5)
        self.assertEqual(self.down_count(), 1)

    def test_joining_stop_and_replacement_wait_on_a_failing_held_down(self) -> None:
        self.set_mode(down_barrier=True, down_exit=5)
        first = self.start_dev("--headless", name="wrapper1")
        self.wait_for(lambda: (self.control / "tui-ready").exists(), first)
        self.wait_for(lambda: profile_env.read_teardown_owner(self.repo, "hybrid") is not None, first)
        first_token = profile_env.read_teardown_owner(self.repo, "hybrid")["token"]
        stopper = self.start_dev("stop", name="stopper")
        self.wait_for(lambda: self.down_count() >= 1, stopper)
        replacement = self.start_dev("--headless", name="wrapper2")
        time.sleep(0.5)
        self.assertIsNone(stopper.poll())
        self.assertIsNone(replacement.poll())
        self.assertEqual(profile_env.read_teardown_owner(self.repo, "hybrid")["token"], first_token)
        self.assertEqual(self.down_count(), 1)
        (self.control / "release-down").write_text("1")
        self.assertEqual(self.wait_exit(first), 5)
        self.assertEqual(self.wait_exit(stopper), 5)
        self.wait_for(
            lambda: (profile_env.read_teardown_owner(self.repo, "hybrid") or {}).get("token") not in (None, first_token),
            replacement,
        )
        self.assertEqual(self.wait_exit(replacement), 5)
        self.assertEqual(self.down_count(), 2)
        calls = self.calls()
        self.assertLess(calls.index("down-end"), len(calls) - 1 - calls[::-1].index("container hybrid down"))

    def test_owner_loss_during_successful_down_keeps_the_failed_start_code(self) -> None:
        self.set_mode(fail_start=True, fail_code=3, down_barrier=True)
        wrapper = self.start_dev("--headless")
        self.wait_for(lambda: self.down_count() >= 1, wrapper)
        wrapper.kill()
        wrapper.wait(timeout=10)
        stopper = self.start_dev("stop", name="stopper")
        time.sleep(0.5)
        self.assertIsNone(stopper.poll())
        self.assertEqual(self.down_count(), 1)
        (self.control / "release-down").write_text("1")
        self.assertEqual(self.wait_exit(stopper), 3)
        self.assertEqual(self.down_count(), 1)

    def test_replacement_wait_preserves_the_failed_start_for_the_joiner(self) -> None:
        self.set_mode(fail_start=True, fail_code=3, down_barrier=True)
        first = self.start_dev("--headless", name="wrapper1")
        self.wait_for(lambda: self.down_count() >= 1, first)
        stopper = self.start_dev("stop", name="stopper")
        self.wait_for(lambda: (self.control / "stop-requested").exists(), stopper)
        replacement = self.start_dev("--headless", name="wrapper2")
        time.sleep(0.5)
        self.assertIsNone(stopper.poll())
        self.assertIsNone(replacement.poll())
        self.assertEqual(
            profile_env.startup_failure(self.repo, "hybrid"), 3,
            "a waiting replacement must not erase the old run's failed-start marker",
        )
        (self.control / "release-down").write_text("1")
        self.assertEqual(self.wait_exit(first), 3)
        self.assertEqual(self.wait_exit(stopper), 3)
        self.assertEqual(self.wait_exit(replacement), 3)
        self.assertEqual(self.down_count(), 2)


if __name__ == "__main__":
    unittest.main()
