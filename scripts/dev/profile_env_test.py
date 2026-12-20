#!/usr/bin/env python3
"""Hermetic tests for profile_env.py. No Effigy, containers or external network."""

from __future__ import annotations

import http.server
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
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


def listening_services(case: unittest.TestCase) -> list[dict]:
    """Status rows for Postgres, Mailpit and Silo that pass the real probes."""

    class Ready(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args: object) -> None:
            pass

    def listening_port() -> int:
        sock = socket.socket()
        case.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        return sock.getsockname()[1]

    silo = http.server.HTTPServer(("127.0.0.1", 0), Ready)
    threading.Thread(target=silo.serve_forever, daemon=True).start()
    case.addCleanup(silo.server_close)
    case.addCleanup(silo.shutdown)
    return [
        {"name": name, "status": "Up 2 minutes", "ports": [f"127.0.0.1:{host}->{inner}/tcp"]}
        for name, host, inner in (
            ("postgres", listening_port(), 5432),
            ("mailpit", listening_port(), 1025),
            ("silo", silo.server_port, 9000),
        )
    ]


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
        status = {"services": listening_services(self)}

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


class HybridExecTest(unittest.TestCase):
    """The command `export.toml` renders for `hybrid:exec`, run as written."""

    FAKE_EFFIGY = '''#!__PYTHON__
import json, sys
STATUSES = json.loads(__STATUSES__)
args = sys.argv[1:]
if args[-2:] == ["status", "--json"]:
    print(json.dumps({"ok": True, "result": STATUSES[args[-3]]}))
elif args[-2:] == ["hosts", "--json"] and STATUSES[args[-3]]["running"]:
    print(json.dumps({"ok": True, "result": json.loads(__HOSTS__)}))
else:
    print(json.dumps({"ok": False, "error": {"message": "unexpected " + " ".join(args)}}))
'''

    def hybrid_exec(self, running: tuple[str, ...]) -> subprocess.CompletedProcess:
        export = Path(__file__).resolve().parents[2] / "export.toml"
        rendered = re.search(
            r"""^\[tasks\."hybrid:exec"\]$.*?^run = '([^']*)'$""",
            export.read_text(encoding="utf-8"),
            re.MULTILINE | re.DOTALL,
        ).group(1)
        program = "import os; print(os.environ['DATABASE_URL'])"
        # The trailing `--` belongs to the caller's command and must reach it.
        args = f"{shlex.quote(sys.executable)} -c {shlex.quote(program + '; import sys; print(sys.argv[1:])')} -- --last"
        command = shlex.split(
            rendered.replace("{{ bundle.root }}", str(export.parent)).replace("{args}", args)
        )
        command[0] = sys.executable

        statuses = {}
        for name in ("hybrid", "hybrid-release"):
            up = name in running
            # A stopped profile still lists its containers, without ports.
            services = listening_services(self) if up else [
                {"name": "postgres", "status": "Exited (0) 1 minute ago", "ports": []}
            ]
            statuses[name] = {"services": services, "running": up}
        self.ports = {
            name: profile_env.published_port(statuses[name], "postgres", 5432) for name in running
        }

        with tempfile.TemporaryDirectory() as root:
            fake = Path(root, "effigy")
            fake.write_text(
                self.FAKE_EFFIGY.replace("__PYTHON__", sys.executable)
                .replace("__STATUSES__", repr(json.dumps(statuses)))
                .replace("__HOSTS__", repr(json.dumps(report()))),
                encoding="utf-8",
            )
            fake.chmod(0o755)
            env = {
                **os.environ,
                "PATH": f"{root}{os.pathsep}{os.environ.get('PATH', '')}",
                "EFFIGY_PROFILE_REPO": root,
                "EFFIGY_PROFILE_DATABASE": "acme",
                **{f"EFFIGY_PROFILE_{role.upper()}_DECLARED": domain for role, domain in DECLARED.items()},
                "NODE_EXTRA_CA_CERTS": str(Path(root, "ca.pem")),
            }
            return subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)

    def assert_used(self, profile: str) -> None:
        proc = self.hybrid_exec((profile,))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # stdout is the command's own; the profile note stays on stderr.
        self.assertEqual(
            proc.stdout,
            f"postgres://postgres:secret@127.0.0.1:{self.ports[profile]}/acme\n['--', '--last']\n",
        )
        self.assertEqual(proc.stderr, f"profile: using {profile}\n")

    def test_uses_hybrid_when_it_is_running(self) -> None:
        self.assert_used("hybrid")

    def test_uses_hybrid_release_when_it_is_running(self) -> None:
        self.assert_used("hybrid-release")

    def test_neither_running_names_both_start_commands(self) -> None:
        proc = self.hybrid_exec(())
        self.assertEqual((proc.returncode, proc.stdout), (1, ""))
        self.assertIn("`effigy dev:hybrid` or `effigy dev:hybrid:release`", proc.stderr)

    def test_both_running_refuses_without_running_the_command(self) -> None:
        proc = self.hybrid_exec(("hybrid", "hybrid-release"))
        self.assertEqual((proc.returncode, proc.stdout), (1, ""))
        self.assertIn("hybrid and hybrid-release both report as running", proc.stderr)


class MaintenanceSelectionTest(unittest.TestCase):
    def test_running_profiles_and_ambiguous_states(self):
        profiles = {"stack": "dev:container", **profile_env.HYBRID_PROFILES}
        for running in (("stack",), ("hybrid",), ("hybrid-release",), (), ("stack", "hybrid")):
            with self.subTest(running=running):
                def status(_repo, name):
                    return {"services": [{"status": "Up" if name in running else "Exited"}]}
                with mock.patch.object(profile_env, "status_report", side_effect=status):
                    if len(running) == 1:
                        self.assertEqual(profile_env.running_profile(Path("/repo"), profiles, "development")[0], running[0])
                    else:
                        with self.assertRaises(profile_env.ProfileError):
                            profile_env.running_profile(Path("/repo"), profiles, "development")


class RunningStateTest(unittest.TestCase):
    def test_only_an_up_container_counts(self) -> None:
        for state, expected in (
            ("Up 3 minutes", True),
            ("running", True),
            ("Up 2 seconds (health: starting)", True),
            ("Up 1 hour (Paused)", False),
            ("Exited (0) 1 minute ago", False),
            ("Created", False),
        ):
            with self.subTest(state=state):
                self.assertIs(profile_env.is_running({"services": [{"status": state}]}), expected)
        self.assertFalse(profile_env.is_running({"services": []}))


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
    def test_bootstraps_and_reports_ready_before_idling(self) -> None:
        repo = Path("/repo")
        env = {"EFFIGY_PROFILE_BUCKET": "acme-media"}
        calls = mock.Mock()
        calls.effigy.return_value = completed(out="effective hosts\n")
        calls.pause.side_effect = KeyboardInterrupt
        with mock.patch.object(profile_env, "bootstrap", calls.bootstrap), \
             mock.patch.object(profile_env, "effigy", calls.effigy), \
             mock.patch.object(profile_env.signal, "pause", calls.pause), \
             mock.patch("builtins.print", calls.print):
            with self.assertRaises(KeyboardInterrupt):
                profile_env.run_session(repo, "hybrid", env)
        self.assertEqual(calls.mock_calls, [
            mock.call.bootstrap(repo, "hybrid", env),
            mock.call.effigy(repo, "container", "hybrid", "hosts"),
            mock.call.print("effective hosts", flush=True),
            mock.call.print("[dev] ready", flush=True),
            mock.call.pause(),
        ])

    def test_failed_bootstrap_exits_before_reporting_ready(self) -> None:
        with mock.patch.object(profile_env, "bootstrap", side_effect=profile_env.ProfileError("failed")), \
             mock.patch.object(profile_env, "effigy") as effigy, \
             mock.patch.object(profile_env.signal, "pause") as pause:
            with self.assertRaisesRegex(profile_env.ProfileError, "failed"):
                profile_env.run_session(Path("/repo"), "hybrid", {})
        effigy.assert_not_called()
        pause.assert_not_called()


class StopProfileTest(unittest.TestCase):
    def status(self, state: str, cleanup: str | None = None, ownership: str | None = None) -> mock.Mock:
        view = {"schema": "effigy.managed.status.v1", "state": state}
        if cleanup:
            view["run"] = {"cleanup": cleanup}
        if ownership:
            view["environment"] = {"ownership": ownership}
        return completed(out=json.dumps({"ok": True, "result": view}))

    def test_managed_run_stops_through_effigy(self) -> None:
        for view in (self.status("running", ownership="borrowed"), self.status("interrupted"),
                     self.status("stopping"), self.status("failed-cleanup", "incomplete")):
            with self.subTest(view=view.stdout), \
                 mock.patch.object(profile_env, "effigy", return_value=view) as effigy, \
                 mock.patch.object(subprocess, "run", return_value=completed(6)) as run:
                self.assertEqual(profile_env.stop_profile(Path("/repo"), "hybrid", "dev"), 6)
                effigy.assert_called_once_with(Path("/repo"), "--json", "dev", "status")
                self.assertEqual(run.call_args.args[0], ["effigy", "--repo", "/repo", "dev", "stop"])

    def test_standalone_down_works_without_a_live_managed_run(self) -> None:
        for view in (self.status("not-recorded"), self.status("stopped", "complete")):
            with self.subTest(view=view.stdout), \
                 mock.patch.object(profile_env, "effigy", return_value=view), \
                 mock.patch.object(subprocess, "run", return_value=completed()) as run:
                self.assertEqual(profile_env.stop_profile(Path("/repo"), "hybrid-release", "dev:hybrid:release"), 0)
                self.assertEqual(
                    run.call_args.args[0], ["effigy", "--repo", "/repo", "container", "hybrid-release", "down"]
                )

    def test_missing_status_evidence_does_not_stop_the_environment(self) -> None:
        for view in (self.status("unknown"), completed(out="unreadable"), completed(1, err="refused")):
            with self.subTest(view=view.stdout), \
                 mock.patch.object(profile_env, "effigy", return_value=view), \
                 mock.patch.object(subprocess, "run") as run:
                with self.assertRaises(profile_env.ProfileError):
                    profile_env.stop_profile(Path("/repo"), "hybrid", "dev")
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
