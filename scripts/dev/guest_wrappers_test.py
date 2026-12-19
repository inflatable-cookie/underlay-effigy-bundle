#!/usr/bin/env python3
"""Fixture tests for the container-mode guest wrappers.

`guest-oxide.sh` (Rust workloads: S3 public origin) and `guest-ui-dev.sh`
(front/admin dev panes: consumer dev-server allowed hosts) run against a fake `effigy` that
answers `container hosts --json` from a fixture file and echoes the environment
it was started with. Stubs stand in for `bun` (runs node), `uname`, `flock` and
`rustup`, so the Linux guest path runs on the host with no containers.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
OXIDE = HERE / "guest-oxide.sh"
UI_DEV = HERE / "guest-ui-dev.sh"

SCOPED = {
    "ok": True,
    "result": {
        "routes": [
            {"declared": "acme.test", "origin": "https://acme-w1234abcd.test", "kind": "http"},
            {"declared": "admin.acme.test", "origin": "https://admin.acme-w1234abcd.test", "kind": "http"},
            {"declared": "api.acme.test", "origin": "https://api.acme-w1234abcd.test", "kind": "http"},
            {"declared": "s3.acme.test", "origin": "https://s3.acme-w1234abcd.test", "kind": "http"},
        ]
    },
}

REFUSED = {"ok": False, "error": {"message": "host state is masked"}}

FAKE_EFFIGY = """#!/bin/sh
if [ "$1" = container ] && [ "$2" = hosts ] && [ "$3" = --json ]; then
  cat "$HOSTS_PAYLOAD"
  exit "$HOSTS_EXIT"
fi
printf 'S3=%s\\n' "${EFFIGY_PROFILE_S3_PUBLIC_URL-}"
printf 'ALLOWED=%s\\n' "${EFFIGY_PROFILE_ALLOWED_HOSTS-}"
printf 'VITE=%s\\n' "${__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS-}"
printf 'ARGS=%s\\n' "$*"
"""

FAKE_UNAME = """#!/bin/sh
case "$1" in
  -s) echo Linux ;;
  -m) echo aarch64 ;;
  *) echo Linux ;;
esac
"""


def executable(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class GuestWrapperTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="guest-wrappers-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.payload = self.root / "hosts.json"
        executable(self.bin / "effigy", FAKE_EFFIGY)
        executable(self.bin / "uname", FAKE_UNAME)
        executable(self.bin / "flock", "#!/bin/sh\nexit 0\n")
        executable(self.bin / "rustup", "#!/bin/sh\nexit 0\n")
        # `bun <script>` runs the bundle's helper under node, which is on the host.
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is needed to run guest-hosts.mjs")
        executable(self.bin / "bun", f'#!/bin/sh\nexec "{node}" "$@"\n')
        self.cache = self.root / "cache"

    def env(self, hosts: dict) -> dict[str, str]:
        self.payload.write_text(json.dumps(hosts), encoding="utf-8")
        return {
            **{
                k: v for k, v in os.environ.items()
                if not k.startswith("__VITE") and k != "EFFIGY_PROFILE_ALLOWED_HOSTS"
            },
            "PATH": f"{self.bin}:{os.environ.get('PATH', '')}",
            "HOSTS_PAYLOAD": str(self.payload),
            "HOSTS_EXIT": "1" if hosts is REFUSED else "0",
            "XDG_CACHE_HOME": str(self.cache),
            "HOME": str(self.root),
        }

    def oxide(self, hosts: dict, declared_s3: str | None) -> subprocess.CompletedProcess[str]:
        # The oxide binary is already provisioned, so the wrapper skips its download.
        target_dir = self.cache / "underlay" / "oxide" / "v0.9.11" / "aarch64-unknown-linux-gnu"
        target_dir.mkdir(parents=True)
        executable(target_dir / "oxide", "#!/bin/sh\nexit 0\n")
        env = self.env(hosts)
        env.pop("EFFIGY_PROFILE_S3_PUBLIC_URL", None)
        if declared_s3 is not None:
            env["EFFIGY_PROFILE_S3_PUBLIC_URL"] = declared_s3
        return subprocess.run(
            ["sh", str(OXIDE), str(self.root), "app-api/api"],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=60, check=False,
        )

    def ui(self, hosts: dict) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["sh", str(UI_DEV), "app-front/dev", "api.acme.test", "acme.test", "admin.acme.test"],
            cwd=self.root, env=self.env(hosts), capture_output=True, text=True, timeout=60, check=False,
        )

    def test_rust_workloads_take_the_scoped_s3_origin_from_the_guest_map(self) -> None:
        out = self.oxide(SCOPED, "https://s3.acme.test")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("S3=https://s3.acme-w1234abcd.test", out.stdout)
        self.assertIn("ARGS=app-api/api", out.stdout)

    def test_rust_workloads_keep_the_declared_s3_origin_when_the_map_is_refused(self) -> None:
        # The old-binary path: the declared value stays, with a visible warning.
        out = self.oxide(REFUSED, "https://s3.acme.test")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("S3=https://s3.acme.test", out.stdout)
        self.assertIn("keeping declared EFFIGY_PROFILE_S3_PUBLIC_URL", out.stderr)

    def test_rust_workloads_without_a_declared_s3_url_skip_the_lookup(self) -> None:
        out = self.oxide(SCOPED, None)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("S3=\n", out.stdout)
        self.assertNotIn("keeping declared", out.stderr)

    def test_front_pane_allows_the_scoped_app_hosts_then_runs_the_selector(self) -> None:
        out = self.ui(SCOPED)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn(
            "ALLOWED=api.acme-w1234abcd.test,acme-w1234abcd.test,admin.acme-w1234abcd.test",
            out.stdout,
        )
        self.assertIn("VITE=\n", out.stdout)
        self.assertIn("ARGS=app-front/dev", out.stdout)
        self.assertEqual(out.stderr, "")

    def test_front_pane_starts_unchanged_with_a_warning_when_the_map_is_refused(self) -> None:
        out = self.ui(REFUSED)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("ALLOWED=\n", out.stdout)
        self.assertIn("VITE=\n", out.stdout)
        self.assertIn("scoped hostnames unavailable", out.stderr)
        self.assertIn("ARGS=app-front/dev", out.stdout)


if __name__ == "__main__":
    unittest.main()
