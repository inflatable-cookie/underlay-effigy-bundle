#!/usr/bin/env python3
"""Environment and lifecycle glue for the opt-in host profiles.

Effigy owns isolation: it scopes hostnames, ports and loopback aliases per
checkout, supervises the managed listeners and reports the effective names
through `effigy container <name> hosts --json`. This helper translates that
report into the variables Underlay apps already read, bootstraps the
profile's object store, and runs the bounded `dev:test` cycle.

    profile_env.py exec <container> [--self ROLE] -- COMMAND...
    profile_env.py bootstrap <container>
    profile_env.py test <container> --task SELECTOR --timeout SECS [--database-only]
    profile_env.py dev <container> --tui SELECTOR [--headless | --detach | stop | status | logs ...]
    profile_env.py session <container> --start SELECTOR
    profile_env.py follow <container> <process>
"""

from __future__ import annotations

import argparse
import codecs
import contextlib
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urlsplit

ROLES = ("api", "front", "admin", "s3")
DATABASE_USER = "postgres"
DATABASE_PASSWORD = "secret"  # catalog postgres default; local loopback only
SILO_ACCESS_KEY = "minioadmin"  # catalog silo default; local loopback only
SILO_SECRET_KEY = "minioadmin"
POSTGRES_PORT = 5432
SMTP_PORT = 1025
S3_PORT = 9000
SERVICE_WAIT_SECS = 120
# Containers whose storage exists only for `dev:test`: the bundle declares them
# with no `data_from`, so their volumes are named for the test environment and
# belong to nothing else. Only these may be wiped.
TEST_CONTAINERS = ("test", "test-db")


class ProfileError(RuntimeError):
    pass


def repo_root() -> Path:
    explicit = os.environ.get("EFFIGY_PROFILE_REPO")
    if explicit:
        return Path(explicit).resolve()
    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=False
    )
    if top.returncode != 0:
        raise ProfileError("profile commands must run inside the consumer checkout")
    return Path(top.stdout.strip()).resolve()


def nested_environment() -> dict[str, str]:
    """Caller environment minus Effigy's internal and per-listener variables.

    A managed child inherits them from its supervisor; passed on, they change
    a nested `effigy` call's output shape and listener identity.
    """
    return {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("EFFIGY_INTERNAL_", "EFFIGY_MANAGED_HOST_"))
    }


def effigy(repo: Path, *args: str, timeout: float | None = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["effigy", "--repo", str(repo), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=nested_environment(),
    )


def hosts_report(repo: Path, container: str) -> dict:
    result = effigy(repo, "container", container, "hosts", "--json")
    try:
        envelope = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise ProfileError(
            f"`effigy container {container} hosts` failed; this profile needs an Effigy build "
            f"with managed host listeners.\n{result.stderr.strip()}"
        ) from None
    report = envelope.get("result") if isinstance(envelope, dict) else None
    if not envelope.get("ok") or not isinstance(report, dict):
        error = envelope.get("error") or {}
        detail = error.get("message") if isinstance(error, dict) else error
        raise ProfileError(
            f"`effigy container {container} hosts` refused: {detail or result.stderr.strip()}"
        )
    return report


def status_report(repo: Path, container: str) -> dict:
    result = effigy(repo, "container", container, "status", "--json")
    try:
        envelope = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise ProfileError(f"`effigy container {container} status` failed:\n{result.stderr.strip()}") from None
    report = envelope.get("result") if isinstance(envelope, dict) else None
    if not envelope.get("ok") or not isinstance(report, dict):
        raise ProfileError(f"`effigy container {container} status` refused: {envelope.get('error')}")
    return report


def published_port(status: dict, service: str, container_port: int) -> int:
    """Host loopback port Effigy published for `service`'s `container_port`.

    Accepts the runtime's `[ADDR:]HOST->CONTAINER[/proto]` forms, including
    ranges such as `11940-11941->9000-9001/tcp`.
    """
    for entry in status.get("services", []):
        if entry.get("name") != service:
            continue
        for mapping in entry.get("ports", []):
            host, _, inner = mapping.partition("->")
            inner = inner.split("/", 1)[0]
            host = host.rsplit(":", 1)[-1]
            host_lo, _, host_hi = host.partition("-")
            inner_lo, _, inner_hi = inner.partition("-")
            if not (host_lo.isdigit() and inner_lo.isdigit()):
                continue
            offset = container_port - int(inner_lo)
            if 0 <= offset <= int(inner_hi or inner_lo) - int(inner_lo):
                return int(host_lo) + offset
    raise ProfileError(f"the profile publishes no host port for {service}:{container_port}")


def tcp_ready(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return True
    except OSError:
        return False


def silo_ready(port: int) -> bool:
    # The runtime's port forwarder accepts TCP before Silo listens, so ask
    # Silo itself.
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/minio/health/live", timeout=2) as response:
            return response.status == 200
    except OSError:
        return False


SERVICE_PROBES = {
    "postgres": (POSTGRES_PORT, tcp_ready),
    "mailpit": (SMTP_PORT, tcp_ready),
    "silo": (S3_PORT, silo_ready),
}


def wait_for_services(
    status: dict,
    probes: dict = SERVICE_PROBES,
    timeout: float = SERVICE_WAIT_SECS,
    clock=time.monotonic,
    sleep=time.sleep,
) -> None:
    """Wait until each service answers on its published loopback port.

    Effigy starts host processes once the containers launch, which can be
    before a service is ready; an app that sets up storage at startup would
    otherwise race it.
    """
    pending = {
        service: (published_port(status, service, port), probe)
        for service, (port, probe) in probes.items()
    }
    deadline = clock() + timeout
    while pending:
        for service, (port, probe) in list(pending.items()):
            if probe(port):
                del pending[service]
        if not pending:
            return
        if clock() >= deadline:
            raise ProfileError(
                f"services not ready after {timeout:.0f}s: {', '.join(sorted(pending))}"
            )
        sleep(0.5)


def declared_domains(env: dict[str, str]) -> dict[str, str]:
    domains = {}
    for role in ROLES:
        value = env.get(f"EFFIGY_PROFILE_{role.upper()}_DECLARED")
        if not value:
            raise ProfileError(f"EFFIGY_PROFILE_{role.upper()}_DECLARED is not set by the bundle")
        domains[role] = value
    return domains


def shared_apex(hosts: list[str]) -> str:
    """Longest common dot-suffix of the app hosts, e.g. `acme.test`."""
    labels = [host.split(".") for host in hosts]
    shared: list[str] = []
    for parts in zip(*(reversed(label) for label in labels)):
        if len(set(parts)) != 1:
            break
        shared.insert(0, parts[0])
    if len(shared) < 2:
        raise ProfileError(f"app hosts {hosts} share no registrable apex for cookies")
    return ".".join(shared)


def app_environment(report: dict, status: dict, declared: dict[str, str], database: str) -> dict[str, str]:
    """Map Effigy's host and status reports onto the Underlay app variables.

    Public names come from the effective host map; service connections use
    the published loopback ports, so they need no gateway DNS.
    """
    http = {route["declared"]: route for route in report.get("routes", []) if route.get("kind") == "http"}
    origins = {}
    for role, domain in declared.items():
        route = http.get(domain)
        if route is None:
            raise ProfileError(f"the profile declares no `{domain}` route for {role}")
        origins[role] = route["origin"]

    api = urlsplit(origins["api"])
    https_port = api.port or 443
    return {
        "CORS_ORIGINS": f"{origins['front']},{origins['admin']}",
        # Effigy's cookie_domain follows the first service route, not the
        # app listeners, so derive it from the app hosts themselves.
        "COOKIE_DOMAIN": "." + shared_apex(
            [urlsplit(origins[role]).hostname for role in ("api", "front", "admin")]
        ),
        "DATABASE_URL": (
            f"postgres://{DATABASE_USER}:{DATABASE_PASSWORD}"
            f"@127.0.0.1:{published_port(status, 'postgres', POSTGRES_PORT)}/{database}"
        ),
        "SMTP_HOST": "127.0.0.1",
        "SMTP_PORT": str(published_port(status, "mailpit", SMTP_PORT)),
        "EFFIGY_PROFILE_S3_ENDPOINT": f"http://127.0.0.1:{published_port(status, 'silo', S3_PORT)}",
        # The profile's own Silo, not a deployed store: its catalog
        # credentials, and no instance-metadata lookup on a miss.
        "AWS_ACCESS_KEY_ID": SILO_ACCESS_KEY,
        "AWS_SECRET_ACCESS_KEY": SILO_SECRET_KEY,
        "AWS_EC2_METADATA_DISABLED": "true",
        "EFFIGY_PROFILE_API_PUBLIC_URL": origins["api"],
        "EFFIGY_PROFILE_FRONT_PUBLIC_URL": origins["front"],
        "EFFIGY_PROFILE_ADMIN_PUBLIC_URL": origins["admin"],
        "EFFIGY_PROFILE_S3_PUBLIC_URL": origins["s3"],
        "EFFIGY_PROFILE_GATEWAY_HTTPS_PORT": str(https_port),
    }


def gateway_ca_file(env: dict[str, str], mkcert_caroot=None) -> str | None:
    """CA that signs the gateway's certificates, for host-side HTTPS clients.

    The workspace image installs it for container apps; host Node/Bun
    processes need it via NODE_EXTRA_CA_CERTS to call their own API through
    the gateway. A private gateway keeps its CA in its state root; the shared
    gateway uses mkcert's root.
    """
    private_root = env.get("EFFIGY_GATEWAY_PRIVATE_STATE_ROOT")
    if private_root:
        candidate = Path(private_root) / "ca" / "rootCA.pem"
        return str(candidate) if candidate.is_file() else None
    if mkcert_caroot is None:
        try:
            result = subprocess.run(
                ["mkcert", "-CAROOT"], capture_output=True, text=True, timeout=10, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        mkcert_caroot = result.stdout.strip() if result.returncode == 0 else ""
    candidate = Path(mkcert_caroot) / "rootCA.pem" if mkcert_caroot else None
    return str(candidate) if candidate is not None and candidate.is_file() else None


def container_environment(database: str, bucket: str, s3_public_url: str) -> dict[str, str]:
    """Service connections for the in-container Rust workloads.

    The container-mode twin of `app_environment`'s service subset: the same
    variables and credentials, addressed by plain Compose service names
    instead of published loopback ports. Plain names resolve in every
    checkout, while a linked worktree scopes container DNS to its own base
    domain and the declared `postgres.<host>` name stops resolving inside
    the guest. `export.toml` renders this same set as task env on the
    `workspace:rust:*` guest tasks; the fixture tests pin the two together
    so the modes do not drift. The S3 credentials mirror hybrid's: the
    profile store's catalog credentials (`minioadmin`), which the vault
    generator also stores for these keys, and no instance-metadata lookup
    on a miss. The S3 public URL is the declared gateway name, the baseline
    that `guest-oxide.sh` starts from: inside the guest it swaps in the
    checkout's effective origin read from `container hosts --json`
    (effigy#1340), so a linked worktree's presigned URLs use the scoped
    name, and keeps this value when that map is unreadable. Browser-facing
    origins are not part of this set.
    """
    return {
        "DATABASE_URL": (
            f"postgres://{DATABASE_USER}:{DATABASE_PASSWORD}@postgres:{POSTGRES_PORT}/{database}"
        ),
        "SMTP_HOST": "mailpit",
        "SMTP_PORT": str(SMTP_PORT),
        "EFFIGY_PROFILE_BUCKET": bucket,
        "EFFIGY_PROFILE_S3_ENDPOINT": f"http://silo:{S3_PORT}",
        "EFFIGY_PROFILE_S3_PUBLIC_URL": s3_public_url,
        "AWS_ACCESS_KEY_ID": SILO_ACCESS_KEY,
        "AWS_SECRET_ACCESS_KEY": SILO_SECRET_KEY,
        "AWS_EC2_METADATA_DISABLED": "true",
    }


def database_environment(status: dict, database: str) -> dict[str, str]:
    """The only variable a Postgres-only profile can supply: the database URL.

    A database-only profile publishes no HTTP routes, mail or object store, so
    nothing else in the app environment has a source.
    """
    return {
        "DATABASE_URL": (
            f"postgres://{DATABASE_USER}:{DATABASE_PASSWORD}"
            f"@127.0.0.1:{published_port(status, 'postgres', POSTGRES_PORT)}/{database}"
        )
    }


def resolved_environment(
    repo: Path, container: str, env: dict[str, str], wait: bool = False, database_only: bool = False
) -> dict[str, str]:
    database = env.get("EFFIGY_PROFILE_DATABASE")
    if not database:
        raise ProfileError("EFFIGY_PROFILE_DATABASE is not set by the bundle")
    status = status_report(repo, container)
    if database_only:
        if wait:
            wait_for_services(status, probes={"postgres": SERVICE_PROBES["postgres"]})
        return database_environment(status, database)
    if wait:
        wait_for_services(status)
    values = app_environment(hosts_report(repo, container), status, declared_domains(env), database)
    if not env.get("NODE_EXTRA_CA_CERTS"):
        ca = gateway_ca_file(env)
        if ca:
            values["NODE_EXTRA_CA_CERTS"] = ca
    return values


def cors_document(origins: list[str]) -> str:
    rules = "".join(f"<AllowedOrigin>{origin}</AllowedOrigin>" for origin in origins)
    return (
        "<CORSConfiguration><CORSRule>"
        + rules
        + "<AllowedMethod>GET</AllowedMethod><AllowedMethod>HEAD</AllowedMethod>"
        "<AllowedMethod>PUT</AllowedMethod><AllowedHeader>*</AllowedHeader>"
        "<ExposeHeader>ETag</ExposeHeader><ExposeHeader>x-amz-request-id</ExposeHeader>"
        "<ExposeHeader>x-amz-id-2</ExposeHeader><MaxAgeSeconds>3000</MaxAgeSeconds>"
        "</CORSRule></CORSConfiguration>"
    )


def bootstrap_script(bucket: str, origins: list[str]) -> str:
    return (
        "set -eu\n"
        "until mc ready local >/dev/null 2>&1; do sleep 1; done\n"
        f"mc mb local/{bucket} --ignore-existing >/dev/null\n"
        f"mc anonymous set download local/{bucket} >/dev/null\n"
        "cat > /tmp/effigy-silo-cors.xml <<'EOF'\n"
        + cors_document(origins)
        + "\nEOF\n"
        f"mc cors set local/{bucket} /tmp/effigy-silo-cors.xml >/dev/null\n"
    )


def bootstrap(repo: Path, container: str, env: dict[str, str]) -> None:
    bucket = env.get("EFFIGY_PROFILE_BUCKET")
    if not bucket:
        raise ProfileError("EFFIGY_PROFILE_BUCKET is not set by the bundle")
    values = resolved_environment(repo, container, env)
    origins = [values["EFFIGY_PROFILE_FRONT_PUBLIC_URL"], values["EFFIGY_PROFILE_ADMIN_PUBLIC_URL"]]
    result = effigy(
        repo,
        "container", container, "shell",
        "--service", "silo",
        "--command", bootstrap_script(bucket, origins),
        timeout=180,
    )
    if result.returncode != 0:
        raise ProfileError(f"object store bootstrap failed:\n{result.stderr.strip()}")
    print(f"[ok] {container}: bucket {bucket} ready for {', '.join(origins)}")


def run_test(
    repo: Path, container: str, task: str, timeout: int, env: dict[str, str], database_only: bool = False
) -> int:
    """Wipe, start and tear down a disposable test profile around one selector.

    The profile's storage is disposable and owned by the test environment, so
    each run begins with its persistent volumes removed: a plain `reset` keeps
    them, which would hand a run the previous run's rows. A database-only
    profile starts Postgres alone and has no object store to bootstrap.
    """
    if not task:
        raise ProfileError(
            "set the bundle input `profiles.test_task` to the selector dev:test should run"
        )
    if container not in TEST_CONTAINERS:
        raise ProfileError(f"refusing to wipe `{container}`: only {', '.join(TEST_CONTAINERS)} are disposable")
    steps = (
        ("reset", ("container", container, "reset", "--wipe-data", "--yes")),
        ("up", ("container", container, "up", "--detach")),
    )
    try:
        for name, args in steps:
            result = effigy(repo, *args, timeout=1800)
            if result.returncode != 0:
                raise ProfileError(f"dev:test {name} failed:\n{result.stderr.strip() or result.stdout.strip()}")
        if not database_only:
            bootstrap(repo, container, env)
        values = resolved_environment(repo, container, env, wait=database_only, database_only=database_only)
        child_env = {**nested_environment(), **values}
        try:
            return subprocess.run(
                ["effigy", "--repo", str(repo), task], env=child_env, timeout=timeout, check=False
            ).returncode
        except subprocess.TimeoutExpired:
            print(f"dev:test: `{task}` exceeded {timeout}s", file=sys.stderr)
            return 124
    finally:
        down = effigy(repo, "container", container, "down", timeout=600)
        if down.returncode != 0:
            print(f"dev:test: teardown needs attention:\n{down.stderr.strip()}", file=sys.stderr)


FRONT_ENDS = ("--headless", "--detach")
RUN_CONTROLS = ("status", "logs", "stop")
# How long an explicit stop waits for a live attached wrapper to finish the
# teardown it owns. The wrapper's own `down` has no timeout (a stack teardown
# can take minutes, like the 600s `dev:test` teardown bound), so the join
# allows the same span before it reports the wrapper as stuck.
OWNER_JOIN_TIMEOUT_SECS = 600.0
OWNER_POLL_SECS = 0.1
# Bound for acquiring the teardown-record lock. Critical sections are a
# single read-modify-write, so anything near this bound is a wedged holder.
RECORD_LOCK_TIMEOUT_SECS = 30.0
# Set for the managed run's panes when this wrapper follows it as text, so
# the services tab can tell a headless caller from the interactive TUI: only
# the former exits promptly on a failed start.
SESSION_HEADLESS_ENV = "EFFIGY_PROFILE_HEADLESS"


def session_marker(repo: Path, container: str) -> Path:
    return repo / ".effigy" / "runtime" / "profile-session" / f"{container}.json"


def record_startup_failure(repo: Path, container: str, code: int) -> None:
    """Remember a failed start so the wrapper can report it after any stop.

    Best effort: a repo that cannot hold the marker still gets the session,
    and the wrapper then falls back to the run's own exit code.
    """
    marker = session_marker(repo, container)
    tmp = marker.with_name(f"{marker.name}.{os.getpid()}.tmp")
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps({"code": code}))
        os.replace(tmp, marker)
    except OSError:
        pass


def startup_failure(repo: Path, container: str) -> int:
    """The recorded failed-start code, or 0 when the start did not fail."""
    try:
        code = int(json.loads(session_marker(repo, container).read_text())["code"])
    except (OSError, ValueError, KeyError, TypeError):
        return 0
    if code == 0:
        return 0
    return code if 1 <= code <= 255 else 1


def clear_startup_failure(repo: Path, container: str) -> None:
    try:
        session_marker(repo, container).unlink()
    except OSError:
        pass


def teardown_owner_path(repo: Path, container: str) -> Path:
    return session_marker(repo, container).parent / f"teardown-{container}.json"


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:32]


def teardown_result_path(repo: Path, container: str, token: str) -> Path:
    # One result file per token: a takeover publishes under both its claim
    # token and the run token, and both must stay readable afterwards.
    return session_marker(repo, container).parent / f"teardown-{container}.result-{_token_digest(token)}.json"


def failed_code_path(repo: Path, container: str, token: str) -> Path:
    return session_marker(repo, container).parent / f"teardown-{container}.failed-{_token_digest(token)}.json"


def write_failed_code(repo: Path, container: str, token: str, code: int) -> bool:
    return _write_json_atomic(failed_code_path(repo, container, token), {"token": token, "code": code})


def read_failed_code(repo: Path, container: str, token: str) -> int:
    """The failed-start code persisted under this run's token (0 if none)."""
    value = _read_json_object(failed_code_path(repo, container, token))
    if value is None or value.get("token") != token:
        return 0
    code = value.get("code")
    return code if isinstance(code, int) and not isinstance(code, bool) and code > 0 else 0


def takeover_claim_path(repo: Path, container: str) -> Path:
    return session_marker(repo, container).parent / f"teardown-{container}.takeover.json"


def _write_json_atomic(path: Path, payload: dict) -> bool:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(payload))
        os.replace(tmp, path)
        return True
    except (OSError, TypeError, ValueError):
        return False


def _read_json_object(path: Path) -> dict | None:
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def process_start_token(pid: int) -> str | None:
    """A fingerprint of a process's start, or None when it cannot be read.

    Linux exposes the start time in `/proc/<pid>/stat` (field 22); macOS has
    no `/proc`, so fall back to `ps` start-time output. A reused PID belongs
    to a later process and carries a different token.
    """
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        text = None
    if text:
        rparen = text.rfind(")")
        fields = text[rparen + 2:].split() if rparen != -1 else []
        # fields[0] is state (field 3); starttime (field 22) is index 19.
        if len(fields) > 19:
            return fields[19]
    try:
        result = subprocess.run(
            ["ps", "-o", "lstart=", "-p", str(pid)],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def process_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _pid_matches(pid: int, recorded_start: str | None) -> bool:
    """True only when `pid` is the very process the record was written for.

    A record without a start fingerprint proves nothing about which process
    now owns the PID, so it never matches: ownership identity is not
    PID-only.
    """
    if recorded_start is None or not process_alive(pid):
        return False
    return process_start_token(pid) == recorded_start


def _process_present(pid: int | None, recorded_start: str | None) -> bool:
    """True when a tracked child process is still present.

    Used only to settle an in-flight `down` child whose PID was recorded
    moments earlier by the process that spawned it; a missing fingerprint
    there falls back to a plain liveness check, unlike owner identity.
    """
    if not pid or not process_alive(pid):
        return False
    if recorded_start is None:
        return True
    return process_start_token(pid) == recorded_start


def _settle_down_child(down_pid: int | None, down_pid_start: str | None) -> None:
    """Wait until an in-flight `down` child is gone before any takeover.

    The child outlives a killed wrapper, and its exit code is not observable
    by another process, so a takeover can only settle it (wait for it to
    finish) and then run its own `down` sequentially, never concurrently.
    """
    deadline = time.monotonic() + OWNER_JOIN_TIMEOUT_SECS
    while _process_present(down_pid, down_pid_start):
        if time.monotonic() >= deadline:
            raise ProfileError(
                f"timed out after {OWNER_JOIN_TIMEOUT_SECS:.0f}s waiting for the "
                f"in-flight teardown process {down_pid} to finish"
            )
        time.sleep(OWNER_POLL_SECS)


def _down_processes_present(repo: Path, container: str, token: str) -> bool:
    """True when a down-child or `down` process for this run is observable.

    Fallback for the spawn window: a parent killed between launching its
    down-child and recording the PID still leaves the child discoverable by
    its command line (this checkout, this container, this run's token for
    the shim; this checkout and container for the `effigy` child itself).
    """
    try:
        result = subprocess.run(
            ["ps", "-axo", "pid=,command="], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0:
        return False
    needles = (str(repo), f"container {container} down")
    for line in result.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        pid, command = int(parts[0]), parts[1]
        if pid in (os.getpid(), os.getppid()):
            continue
        if token in command and "_down_child" in command and str(repo) in command:
            return True
        if all(needle in command for needle in needles):
            return True
    return False


def _settle_recorded_down(repo: Path, container: str, token: str,
                          down_pid: int | None, down_pid_start: str | None,
                          down_started: bool) -> None:
    """Settle an in-flight teardown: recorded child first, then the scan.

    With `down_started` set but no recorded PID, matching processes are
    waited out by observation; when none are observable the child either
    never spawned or already finished, so a sequential takeover is safe.
    """
    if down_pid:
        _settle_down_child(down_pid, down_pid_start)
        return
    if not down_started:
        return
    deadline = time.monotonic() + OWNER_JOIN_TIMEOUT_SECS
    while _down_processes_present(repo, container, token):
        if time.monotonic() >= deadline:
            raise ProfileError(
                f"timed out after {OWNER_JOIN_TIMEOUT_SECS:.0f}s waiting for the "
                f"in-flight teardown of `{container}` to finish"
            )
        time.sleep(OWNER_POLL_SECS)


def teardown_lock_path(repo: Path, container: str) -> Path:
    return session_marker(repo, container).parent / f"teardown-{container}.lock.json"


@contextlib.contextmanager
def record_lock(repo: Path, container: str):
    """Mutual exclusion for teardown-record read-modify-write sections.

    Claims, the wrapper's teardown transition, and result publication each
    check-then-write the owner record; holding this lock across the whole
    section makes those checks atomic against a replacement run claiming
    the record. The lock is an O_EXCL file carrying its holder's identity;
    a holder that is no longer present is stolen from. Sections must be
    short (no waiting for processes) and never nested.
    """
    path = teardown_lock_path(repo, container)
    token = uuid.uuid4().hex
    payload = {"pid": os.getpid(), "token": token, "pid_start": process_start_token(os.getpid())}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise ProfileError(f"could not lock the teardown record for `{container}`: {error}") from None
    deadline = time.monotonic() + RECORD_LOCK_TIMEOUT_SECS
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            holder = _read_json_object(path)
            stale = False
            if holder is not None and isinstance(holder.get("pid"), int):
                stale = not _process_present(holder["pid"], holder.get("pid_start") if isinstance(holder.get("pid_start"), str) else None)
            elif holder is None:
                try:
                    stale = time.time() - path.stat().st_mtime > 5
                except OSError:
                    stale = True
            if stale:
                current = _read_json_object(path)
                if current == holder:
                    try:
                        path.unlink()
                    except OSError:
                        pass
                continue
            if time.monotonic() >= deadline:
                raise ProfileError(
                    f"could not lock the teardown record for `{container}` within "
                    f"{RECORD_LOCK_TIMEOUT_SECS:.0f}s; refusing an uncoordinated transition"
                )
            time.sleep(0.01)
            continue
        except OSError as error:
            raise ProfileError(f"could not lock the teardown record for `{container}`: {error}") from None
        break
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload))
        yield token
    finally:
        current = _read_json_object(path)
        if current is not None and current.get("token") == token:
            try:
                path.unlink()
            except OSError:
                pass


def read_teardown_owner(repo: Path, container: str) -> dict | None:
    """The recorded teardown owner for this checkout and container.

    Shape: `{"pid", "token", "pid_start", "state", "down_pid",
    "down_pid_start", "down_started"}` where state is `running` or
    `teardown`. Anything malformed reads as no owner.
    """
    value = _read_json_object(teardown_owner_path(repo, container))
    if value is None:
        return None
    pid, token, state = value.get("pid"), value.get("token"), value.get("state")
    if not isinstance(pid, int) or isinstance(pid, bool) or not isinstance(token, str) or not token:
        return None
    if state not in ("running", "teardown", "detached"):
        return None
    pid_start = value.get("pid_start")
    down_pid = value.get("down_pid")
    down_pid_start = value.get("down_pid_start")
    return {
        "pid": pid,
        "token": token,
        "state": state,
        "pid_start": pid_start if isinstance(pid_start, str) and pid_start else None,
        "down_pid": down_pid if isinstance(down_pid, int) and not isinstance(down_pid, bool) else None,
        "down_pid_start": down_pid_start if isinstance(down_pid_start, str) and down_pid_start else None,
        "down_started": value.get("down_started") is True,
        "publish_failed": value.get("publish_failed") is True,
        "headless": value.get("headless") is True,
        "failed_code": value.get("failed_code") if isinstance(value.get("failed_code"), int) and not isinstance(value.get("failed_code"), bool) else 0,
    }


def _owner_is_live(owner: dict | None) -> bool:
    if owner is None:
        return False
    return _pid_matches(owner["pid"], owner["pid_start"])


def write_teardown_owner(repo: Path, container: str, pid: int, token: str,
                         pid_start: str | None, state: str,
                         down_pid: int | None = None,
                         down_pid_start: str | None = None,
                         down_started: bool = False,
                         publish_failed: bool = False, headless: bool = False,
                         failed_code: int = 0) -> bool:
    return _write_json_atomic(
        teardown_owner_path(repo, container),
        {"pid": pid, "token": token, "pid_start": pid_start, "state": state,
         "down_pid": down_pid, "down_pid_start": down_pid_start,
         "down_started": down_started, "publish_failed": publish_failed,
         "headless": headless, "failed_code": failed_code},
    )


def write_teardown_result(repo: Path, container: str, token: str, code: int) -> bool:
    return _write_json_atomic(
        teardown_result_path(repo, container, token), {"token": token, "code": code}
    )


def read_teardown_result(repo: Path, container: str, token: str) -> int | None:
    value = _read_json_object(teardown_result_path(repo, container, token))
    if value is None or value.get("token") != token:
        return None
    code = value.get("code")
    if not isinstance(code, int):
        return None
    return code if code == 0 else (code if 1 <= code <= 255 else 1)


def publish_teardown_result(repo: Path, container: str, token: str, code: int) -> bool:
    """Write a teardown result and verify it reads back under the same token."""
    if not write_teardown_result(repo, container, token, code):
        return False
    return read_teardown_result(repo, container, token) == code


def clear_teardown_result(repo: Path, container: str) -> None:
    """Remove every recorded result for this container (all tokens)."""
    parent = session_marker(repo, container).parent
    try:
        candidates = list(parent.glob(f"teardown-{container}.result*.json"))
    except OSError as error:
        raise ProfileError(
            f"could not clear the recorded teardown result for `{container}`: {error}"
        ) from None
    for path in candidates:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError as error:
            raise ProfileError(
                f"could not clear the recorded teardown result for `{container}`: {error}"
            ) from None


def clear_teardown_owner_if_token(repo: Path, container: str, token: str) -> None:
    current = read_teardown_owner(repo, container)
    if current is not None and current["token"] == token:
        try:
            teardown_owner_path(repo, container).unlink()
        except OSError:
            pass


def _inflight_teardown(repo: Path, container: str):
    """The in-flight teardown record (owner or takeover claim), or None."""
    owner = read_teardown_owner(repo, container)
    if owner is not None and owner["state"] == "teardown" and owner["down_started"] and not owner["publish_failed"]:
        return (owner["token"], owner["down_pid"], owner["down_pid_start"], owner["down_started"], owner["pid"], owner["pid_start"])
    claim = read_takeover_claim(repo, container)
    if claim is not None and claim["down_started"] and not claim["publish_failed"]:
        return (claim["token"], claim["down_pid"], claim["down_pid_start"], claim["down_started"], claim["pid"], claim["pid_start"])
    return None


def _sweep_old_results(repo: Path, container: str) -> None:
    """Best-effort removal of week-old per-token result files.

    Per-run results are preserved for their joiners (never deleted by a
    replacement claim); this only bounds accumulation.
    """
    parent = session_marker(repo, container).parent
    try:
        candidates = list(parent.glob(f"teardown-{container}.result-*.json")) + list(
            parent.glob(f"teardown-{container}.failed-*.json")
        )
    except OSError:
        return
    for path in candidates:
        try:
            if time.time() - path.stat().st_mtime > 7 * 24 * 3600:
                path.unlink()
        except OSError:
            pass


def _claim_record(repo: Path, container: str, pid: int, pid_start: str | None,
                  state: str, token: str, headless: bool = False) -> None:
    """Write a new run's owner record after any in-flight teardown settles.

    A replacement must never start while the old teardown is still acting
    on the same environment, and must never erase the old run's outcome: the
    check and the write are one locked section, settling happens outside
    the lock, and the loop rechecks under the lock before writing — so the
    claim lands only once the old shim (recorded PID, else observable
    process) is gone **and** its final result is published (or its owner is
    gone, leaving the shim's own published outcome preserved per-token).
    """
    deadline = time.monotonic() + OWNER_JOIN_TIMEOUT_SECS
    settled: set[str] = set()
    while True:
        pending = None
        with record_lock(repo, container):
            inflight = _inflight_teardown(repo, container)
            if inflight is not None:
                itoken, ipid, istart, _istarted, record_pid, record_pid_start = inflight
                complete = (
                    itoken in settled
                    and (
                        read_teardown_result(repo, container, itoken) is not None
                        or not _pid_matches(record_pid, record_pid_start)
                    )
                    and not _process_present(ipid, istart)
                    and not _down_processes_present(repo, container, itoken)
                )
                if not complete:
                    pending = inflight
            if pending is None:
                held = read_takeover_claim(repo, container)
                if held is not None and (held["publish_failed"] or not _pid_matches(held["pid"], held["pid_start"])):
                    _clear_takeover_claim_if_token(repo, container, held["token"])
                _sweep_old_results(repo, container)
                # The shared startup-failure marker is cleared only now, as
                # the claim lands — never while an old run's teardown is
                # settling, when a joiner may still need its code. (The
                # wrapper also snapshots the code into its own record.)
                clear_startup_failure(repo, container)
                if not write_teardown_owner(repo, container, pid, token, pid_start, state, headless=headless):
                    raise ProfileError(
                        f"could not record the run for `{container}`; "
                        "refusing to start an uncoordinated run"
                    )
                recorded = read_teardown_owner(repo, container)
                if recorded is None or recorded["token"] != token:
                    raise ProfileError(
                        f"the run record for `{container}` did not verify; "
                        "refusing to start an uncoordinated run"
                    )
                return
        was_settled = pending[0] in settled
        _settle_recorded_down(repo, container, pending[0], pending[1], pending[2], pending[3])
        settled.add(pending[0])
        if was_settled:
            time.sleep(OWNER_POLL_SECS)
        if time.monotonic() >= deadline:
            raise ProfileError(
                f"timed out after {OWNER_JOIN_TIMEOUT_SECS:.0f}s waiting for the "
                f"in-flight teardown of `{container}` to finish before starting a new run"
            )


def claim_teardown_ownership(repo: Path, container: str, headless: bool = False) -> tuple[str, str]:
    """Record this process as the one teardown owner for the coming run.

    Reliable or not at all: an attached run that cannot record ownership
    (or cannot fingerprint its own PID) must not start, because its
    teardown would be uncoordinated and could race an explicit stop.
    Raises ProfileError before anything starts.
    """
    pid_start = process_start_token(os.getpid())
    if pid_start is None:
        raise ProfileError(
            "could not fingerprint this process to record teardown ownership; "
            "refusing to start an uncoordinated run"
        )
    token = uuid.uuid4().hex
    _claim_record(repo, container, os.getpid(), pid_start, "running", token, headless=headless)
    return token, pid_start


def record_detached_run(repo: Path, container: str) -> str:
    """Record the run token of a detached run, which has no live wrapper.

    The token is the run identity an explicit stop uses to join or
    take over this run's teardown and to find its published result, even
    when the stop process starts after an earlier stop already finished.
    Reliable or not at all, like the attached claim.
    """
    token = uuid.uuid4().hex
    _claim_record(repo, container, 0, None, "detached", token)
    return token


def clear_teardown_ownership(repo: Path, container: str) -> None:
    """Forget any recorded owner and result (a detached run has no wrapper)."""
    clear_teardown_result(repo, container)
    try:
        teardown_owner_path(repo, container).unlink()
    except FileNotFoundError:
        pass
    except OSError as error:
        raise ProfileError(
            f"could not clear the recorded teardown owner for `{container}`: {error}"
        ) from None


def _preserved_outcome(repo: Path, container: str, owner: dict) -> int | None:
    """The old run's final result, or its shim's published outcome.

    Per-token result files survive a replacement claim, so a joiner of the
    old run can still propagate a failed teardown (or, headless, a failed
    start) after the owner record has been replaced.
    """
    final = read_teardown_result(repo, container, owner["token"])
    if final is not None:
        return final
    shim = read_teardown_result(repo, container, f"{owner['token']}#down")
    if shim is not None:
        # The failed-start code persisted under this run's token at its
        # teardown transition (independent of the mutable owner record,
        # which a replacement may already have overwritten); the owner
        # record's snapshot and the shared marker are fallbacks.
        failed = (
            read_failed_code(repo, container, owner["token"])
            or owner.get("failed_code")
            or (startup_failure(repo, container) if owner.get("headless") else 0)
        )
        return failed or shim
    return None


def _failed_code_snapshot(repo: Path, container: str, before: dict | None) -> int:
    """The failed-start code belonging to the run `before` describes."""
    if not before or not before.get("headless"):
        return 0
    persisted = read_failed_code(repo, container, before["token"])
    if persisted:
        return persisted
    if before.get("failed_code"):
        return before["failed_code"]
    current = read_teardown_owner(repo, container)
    if current is not None and current["token"] == before["token"] and current.get("failed_code"):
        return current["failed_code"]
    return 0


def join_teardown_owner(repo: Path, container: str, owner: dict) -> int | None:
    """Wait for the recorded owner's teardown and return its recorded result.

    Returns None when the owner dies (or its PID is reused, or a replacement
    run overwrites the record) without recording a result, so the caller can
    take over. Before returning None for a dead owner whose `down` child is
    still in flight, the child is settled (waited out), never raced. Raises
    ProfileError when a still-live owner does not finish within
    OWNER_JOIN_TIMEOUT_SECS.
    """
    token, pid, pid_start = owner["token"], owner["pid"], owner["pid_start"]
    last_seen = owner
    deadline = time.monotonic() + OWNER_JOIN_TIMEOUT_SECS
    while True:
        result = read_teardown_result(repo, container, token)
        if result is not None:
            return result
        current = read_teardown_owner(repo, container)
        if current is not None and current["token"] == token:
            last_seen = current
        if current is not None and current["token"] != token:
            return _preserved_outcome(repo, container, last_seen)
        if current is not None and current["token"] == token and current["publish_failed"]:
            return 1
        if not _pid_matches(pid, pid_start):
            if current is not None and current["token"] == token:
                _settle_recorded_down(
                    repo, container, token,
                    current["down_pid"], current["down_pid_start"], current["down_started"],
                )
                settled = read_teardown_owner(repo, container)
                if settled is not None and settled["token"] == token and settled["publish_failed"]:
                    return 1
                if settled is not None and settled["token"] == token:
                    last_seen = settled
                if settled is not None and settled["token"] != token:
                    return _preserved_outcome(repo, container, last_seen)
            return _preserved_outcome(repo, container, last_seen)
        if time.monotonic() >= deadline:
            raise ProfileError(
                f"timed out after {OWNER_JOIN_TIMEOUT_SECS:.0f}s waiting for pid {pid} "
                f"to finish tearing down `{container}`"
            )
        time.sleep(OWNER_POLL_SECS)


def read_takeover_claim(repo: Path, container: str) -> dict | None:
    """The recorded takeover claim electing one stop to own the teardown."""
    value = _read_json_object(takeover_claim_path(repo, container))
    if value is None:
        return None
    pid, token = value.get("pid"), value.get("token")
    if not isinstance(pid, int) or isinstance(pid, bool) or not isinstance(token, str) or not token:
        return None
    pid_start = value.get("pid_start")
    run_token = value.get("run_token")
    down_pid = value.get("down_pid")
    down_pid_start = value.get("down_pid_start")
    return {
        "pid": pid,
        "token": token,
        "pid_start": pid_start if isinstance(pid_start, str) and pid_start else None,
        "run_token": run_token if isinstance(run_token, str) and run_token else None,
        "down_pid": down_pid if isinstance(down_pid, int) and not isinstance(down_pid, bool) else None,
        "down_pid_start": down_pid_start if isinstance(down_pid_start, str) and down_pid_start else None,
        "down_started": value.get("down_started") is True,
        "publish_failed": value.get("publish_failed") is True,
        "include_failure": value.get("include_failure") is True,
        "failed_code": value.get("failed_code") if isinstance(value.get("failed_code"), int) and not isinstance(value.get("failed_code"), bool) else 0,
    }


def _write_takeover_claim(repo: Path, container: str, claim: dict) -> bool:
    return _write_json_atomic(takeover_claim_path(repo, container), claim)


def _clear_takeover_claim_if_token(repo: Path, container: str, token: str) -> None:
    current = read_takeover_claim(repo, container)
    if current is not None and current["token"] == token:
        try:
            takeover_claim_path(repo, container).unlink()
        except OSError:
            pass


def elect_takeover(repo: Path, container: str, run_token: str | None,
                   include_failure: bool = False, failed_code: int = 0) -> dict | None:
    """Atomically claim the takeover for this run, or None if already held.

    The claim file is created with O_EXCL, so exactly one concurrent stop
    wins. The winner's identity is fingerprinted like a wrapper's; a caller
    that cannot fingerprint itself, or cannot verify its claim, raises
    ProfileError rather than running an uncoordinated `down`.
    """
    pid_start = process_start_token(os.getpid())
    if pid_start is None:
        raise ProfileError(
            "could not fingerprint this process to claim the teardown; "
            "refusing to run an uncoordinated teardown"
        )
    claim = {
        "pid": os.getpid(),
        "token": uuid.uuid4().hex,
        "pid_start": pid_start,
        "run_token": run_token,
        "down_pid": None,
        "down_pid_start": None,
        "down_started": False,
        "include_failure": include_failure,
        "failed_code": failed_code,
    }
    path = takeover_claim_path(repo, container)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise ProfileError(f"could not record the takeover claim for `{container}`: {error}") from None
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        return None
    except OSError as error:
        raise ProfileError(f"could not record the takeover claim for `{container}`: {error}") from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(claim))
    except OSError as error:
        _clear_takeover_claim_if_token(repo, container, claim["token"])
        raise ProfileError(f"could not record the takeover claim for `{container}`: {error}") from None
    recorded = read_takeover_claim(repo, container)
    if recorded is None or recorded["token"] != claim["token"]:
        _clear_takeover_claim_if_token(repo, container, claim["token"])
        raise ProfileError(
            f"the takeover claim for `{container}` did not verify; "
            "refusing to run an uncoordinated teardown"
        )
    return claim


def join_takeover_claim(repo: Path, container: str, claim: dict) -> int | None:
    """Wait for an elected takeover's result, or None to re-elect/succeed it.

    A winner that dies mid-teardown is succeeded only after its in-flight
    `down` child settles. Raises ProfileError on join timeout.
    """
    deadline = time.monotonic() + OWNER_JOIN_TIMEOUT_SECS
    current_claim = claim
    while True:
        for token in (current_claim["token"], current_claim["run_token"]):
            if token:
                result = read_teardown_result(repo, container, token)
                if result is not None:
                    return result
        current = read_takeover_claim(repo, container)
        if current is None:
            for token in (current_claim["token"], current_claim["run_token"]):
                if token:
                    result = read_teardown_result(repo, container, token)
                    if result is not None:
                        return result
            for token in (current_claim["token"], current_claim["run_token"]):
                if token:
                    shim = read_teardown_result(repo, container, f"{token}#down")
                    if shim is not None:
                        return (current_claim.get("failed_code") or (read_failed_code(repo, container, current_claim["run_token"]) if current_claim.get("run_token") else 0) or (startup_failure(repo, container) if current_claim.get("include_failure") else 0) or shim)
            return None
        if current["token"] != current_claim["token"]:
            current_claim = current
            continue
        if current["publish_failed"]:
            return 1
        if not _pid_matches(current["pid"], current["pid_start"]):
            _settle_recorded_down(
                repo, container, current["token"],
                current["down_pid"], current["down_pid_start"], current["down_started"],
            )
            settled = read_takeover_claim(repo, container)
            if settled is not None and settled["token"] == current["token"] and settled["publish_failed"]:
                return 1
            # The dead winner's shim published its own outcome under the
            # claim token: propagate it (failure included) instead of
            # re-electing and running a second `down` behind it.
            shim = read_teardown_result(repo, container, f"{current['token']}#down")
            if shim is not None:
                return (current.get("failed_code") or (read_failed_code(repo, container, current["run_token"]) if current.get("run_token") else 0) or (startup_failure(repo, container) if current.get("include_failure") else 0) or shim)
            return None
        if time.monotonic() >= deadline:
            raise ProfileError(
                f"timed out after {OWNER_JOIN_TIMEOUT_SECS:.0f}s waiting for pid "
                f"{current['pid']} to finish tearing down `{container}`"
            )
        time.sleep(OWNER_POLL_SECS)


def spawn_down_child(repo: Path, container: str, token: str, quiet: bool = False):
    """Start the `_down_child` shim for one teardown; return its process.

    The shim (not the caller) waits for `effigy container <name> down` and
    publishes that child's exit code under `<token>#down`, so the outcome
    survives the caller dying mid-teardown: a takeover settles the shim,
    then propagates the published code instead of discarding it behind a
    second `down`. Callers record the shim PID (under the record lock,
    immediately after spawn) and wait via `wait_down_child`.
    """
    streams = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL} if quiet else {}
    argv = [
        sys.executable, str(Path(__file__).resolve()), "_down_child",
        "--repo", str(repo), container, token,
    ]
    if quiet:
        argv.append("--quiet")
    return subprocess.Popen(argv, env=nested_environment(), **streams)


def wait_down_child(child) -> int:
    while True:
        try:
            return child.wait()
        except KeyboardInterrupt:
            continue


def _mark_publish_failed(repo: Path, container: str, token: str) -> None:
    """Best-effort persistent marker that a teardown result could not be published."""
    with contextlib.suppress(ProfileError):
        with record_lock(repo, container):
            owner = read_teardown_owner(repo, container)
            if owner is not None and owner["token"] == token:
                write_teardown_owner(
                    repo, container, owner["pid"], token, owner["pid_start"], owner["state"],
                    down_pid=owner["down_pid"], down_pid_start=owner["down_pid_start"],
                    down_started=owner["down_started"], publish_failed=True,
                    headless=owner["headless"], failed_code=owner["failed_code"],
                )
                return
    claim = read_takeover_claim(repo, container)
    if claim is not None and claim["token"] == token:
        _write_takeover_claim(repo, container, {**claim, "publish_failed": True})


def run_down_child(repo: Path, container: str, token: str, quiet: bool = False) -> int:
    """Shim entry point: run `down` once, publish its code, exit with it.

    Publishes under `<token>#down` (the caller's final result, which may
    fold in a start-failure code, is published by the caller under
    `<token>` itself). A publication failure is marked on the caller's
    record for joiners and turns a successful `down` into exit 1 here.
    """
    streams = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL} if quiet else {}
    child = subprocess.Popen(
        ["effigy", "--repo", str(repo), "container", container, "down"],
        env=nested_environment(), **streams,
    )
    code = wait_down_child(child)
    if not publish_teardown_result(repo, container, f"{token}#down", code):
        _mark_publish_failed(repo, container, token)
        return code or 1
    return code


def session_headless(env: dict, headless: bool | None = None) -> bool:
    if headless is not None:
        return headless
    return env.get(SESSION_HEADLESS_ENV, "").lower() in ("1", "true") or env.get(
        "EFFIGY_MANAGED_HEADLESS", ""
    ).lower() in ("1", "true")


def run_dev(repo: Path, container: str, tui: str, extra: tuple[str, ...] = ()) -> int:
    """Run the TUI, then always stop the profile in the foreground.

    The TUI gives its children a short grace period on quit, too short for a
    stack teardown, so the stop belongs to the caller once the TUI is gone.
    A closed terminal (SIGHUP) or SIGTERM still reaches the stop, silently.

    `extra` is whatever followed `effigy dev`. `--headless` follows the same
    run as text and stops the stack when it ends, like the TUI. `--detach`
    leaves the stack running and returns once the run has started; `stop`
    ends it. `status` and `logs` read the run. Each goes to the managed
    selector unchanged, so Effigy keeps its own refusal for a plain run with
    no terminal.

    An attached wrapper is the one teardown owner for its run: it records
    ownership before the child starts, runs `down` exactly once when the
    child ends, and records the result so an explicit stop that arrives
    while the run is live can join this cleanup instead of issuing a second
    `down` that races it for Effigy's environment gate.
    """
    front_ends = [arg for arg in extra if arg in FRONT_ENDS]
    controls = [arg for arg in extra if arg in RUN_CONTROLS]
    if len(front_ends) > 1 or (front_ends and controls):
        raise ProfileError("use one of --headless, --detach, status, logs or stop")
    if controls:
        return run_control(repo, container, tui, controls[0], extra)
    if front_ends == ["--detach"]:
        return run_detached(repo, container, tui, extra)
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    headless = bool(front_ends) or os.environ.get("EFFIGY_MANAGED_HEADLESS", "").lower() in ("1", "true")
    if not interactive and not headless:
        # Refuse here, before anything starts: a TUI run with no terminal has
        # nothing to show, and the stop below would take down a stack that
        # something else may be using.
        print(
            f"dev: `{tui}` needs an interactive terminal; use `--headless` to follow the run "
            "as text or `--detach` to start it in the background",
            file=sys.stderr,
        )
        return 2
    # With no terminal Effigy resolves the vault itself or refuses naming the
    # fix; an unlock prompt here could only fail.
    if interactive:
        unlocked = ensure_vault_unlocked(repo)
        if unlocked != 0:
            return unlocked
    hung_up = []
    for number in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(number, lambda *_: hung_up.append(True))
    owner_token, owner_pid_start = claim_teardown_ownership(repo, container, headless=headless)
    child_env = nested_environment()
    if headless:
        child_env[SESSION_HEADLESS_ENV] = "1"
    child = subprocess.Popen(["effigy", "--repo", str(repo), tui, *extra], env=child_env)
    while True:
        try:
            code = child.wait()
            break
        except KeyboardInterrupt:
            continue
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    # An explicit stop settles a managed run cleanly even when its start
    # failed, so the recorded failure decides a headless caller's exit.
    failed = startup_failure(repo, container) if headless else 0
    # The check, the teardown transition, the shim spawn and its PID record
    # are one locked section: a replacement claim cannot slip between the
    # check and the write, and the in-flight child is recorded before the
    # lock is released, so no takeover can miss it.
    down_child = None
    with record_lock(repo, container):
        current = read_teardown_owner(repo, container)
        if current is None or current["token"] != owner_token:
            # A replacement run claimed the record while this run was up:
            # it owns the stack now, so this wrapper neither overwrites
            # the record nor tears the replacement's stack down.
            return failed or code
        if not hung_up:
            print(f"[dev] stopping `{container}`...", flush=True)
        if failed and not write_failed_code(repo, container, owner_token, failed):
            raise ProfileError(
                f"could not record the failed-start code for `{container}` under this run; "
                "refusing an uncoordinated `down`"
            )
        if not write_teardown_owner(
            repo, container, os.getpid(), owner_token, owner_pid_start, "teardown",
            down_started=True, headless=headless, failed_code=failed,
        ):
            raise ProfileError(
                f"could not record the teardown of `{container}`; refusing an uncoordinated `down`"
            )
        recorded = read_teardown_owner(repo, container)
        if recorded is None or recorded["token"] != owner_token:
            return failed or code
        down_child = spawn_down_child(repo, container, owner_token, quiet=bool(hung_up))
        # Record the shim PID immediately, still under the lock. A failed
        # record write is not fatal here: the verified transition above
        # (down_started) makes the in-flight teardown observable, the shim
        # publishes its own outcome, and settle-by-scan can find it.
        write_teardown_owner(
            repo, container, os.getpid(), owner_token, owner_pid_start, "teardown",
            down_pid=down_child.pid, down_pid_start=None, down_started=True, headless=headless, failed_code=failed,
        )
        shim_start = process_start_token(down_child.pid) if isinstance(down_child.pid, int) else None
        if shim_start is not None:
            write_teardown_owner(
                repo, container, os.getpid(), owner_token, owner_pid_start, "teardown",
                down_pid=down_child.pid, down_pid_start=shim_start, down_started=True, headless=headless, failed_code=failed,
            )
    down_code = wait_down_child(down_child)
    result = failed or code or down_code
    # Record the result before dropping the owner record, so an explicit
    # stop joining this cleanup sees the outcome even as this process exits.
    # Publication is verified, and on failure the owner record stays with a
    # publish_failed marker: a joiner surfaces the failure instead of
    # electing a silent second teardown.
    published = False
    replaced = False
    with record_lock(repo, container):
        current = read_teardown_owner(repo, container)
        if current is None or current["token"] != owner_token:
            replaced = True
        else:
            published = publish_teardown_result(repo, container, owner_token, result)
            if published:
                clear_teardown_owner_if_token(repo, container, owner_token)
            else:
                write_teardown_owner(
                    repo, container, os.getpid(), owner_token, owner_pid_start, "teardown",
                    down_pid=current["down_pid"], down_pid_start=current["down_pid_start"],
                    down_started=True, publish_failed=True, headless=headless, failed_code=failed,
                )
    if replaced:
        return result
    if not published:
        raise ProfileError(
            f"`container {container} down` teardown result could not be recorded; "
            "a joining stop cannot learn its outcome"
        )
    return result


def run_detached(repo: Path, container: str, tui: str, extra: tuple[str, ...]) -> int:
    """Start the run in the background and leave it, and the stack, running.

    A start that fails stops what it started, so a failed `--detach` never
    leaves a half-started stack behind. No wrapper stays attached, so this
    run records only its run token, never a live owner: an explicit stop
    owns its cleanup under that token.
    """
    record_detached_run(repo, container)
    child_env = {**nested_environment(), SESSION_HEADLESS_ENV: "1"}
    started = subprocess.run(
        ["effigy", "--repo", str(repo), tui, *extra], env=child_env, check=False
    )
    if started.returncode != 0:
        print(f"[dev] `{tui}` did not start (exit {started.returncode}); stopping `{container}`", file=sys.stderr, flush=True)
        stop_stack(repo, container, tui)
    return started.returncode


def run_control(repo: Path, container: str, tui: str, control: str, extra: tuple[str, ...]) -> int:
    """`status`, `logs` and `stop` for the run `--detach` started."""
    if control == "stop":
        return stop_stack(repo, container, tui)
    return subprocess.run(
        ["effigy", "--repo", str(repo), tui, *extra], env=nested_environment(), check=False
    ).returncode


def _take_over_teardown(repo: Path, container: str, token: str | None,
                        include_failure: bool = False, failed_code: int = 0) -> int:
    """Run the profile teardown as the elected owner because no live wrapper can.

    Election is atomic (an O_EXCL claim file): exactly one concurrent stop
    runs `down`, the others join its recorded result. A winner that dies
    mid-teardown is succeeded only after its in-flight `down` settles. No
    retry papers over a gate timeout or a real teardown error, and a result
    that cannot be published surfaces as this caller's failure instead of
    being lost.
    """
    deadline = time.monotonic() + OWNER_JOIN_TIMEOUT_SECS
    while True:
        try:
            claim = elect_takeover(repo, container, token, include_failure=include_failure, failed_code=failed_code)
        except ProfileError as error:
            print(f"[dev] {error}", file=sys.stderr, flush=True)
            return 1
        if claim is None:
            held = read_takeover_claim(repo, container)
            if held is None:
                if time.monotonic() >= deadline:
                    print(f"[dev] timed out electing a teardown owner for `{container}`", file=sys.stderr, flush=True)
                    return 1
                continue
            try:
                joined = join_takeover_claim(repo, container, held)
            except ProfileError as error:
                print(f"[dev] {error}", file=sys.stderr, flush=True)
                return 1
            if joined is not None:
                return joined
            # The elected winner died without a result (its down child has
            # settled inside the join): clear its claim and re-elect.
            _clear_takeover_claim_if_token(repo, container, held["token"])
            if time.monotonic() >= deadline:
                print(f"[dev] timed out electing a teardown owner for `{container}`", file=sys.stderr, flush=True)
                return 1
            continue
        # This caller is the elected takeover owner. Settle any in-flight
        # teardown from the dead owner first (recorded shim PID, else the
        # observable-process scan), never race it.
        current_owner = read_teardown_owner(repo, container)
        if token and current_owner is not None and current_owner["token"] == token:
            try:
                _settle_recorded_down(
                    repo, container, token,
                    current_owner["down_pid"], current_owner["down_pid_start"], current_owner["down_started"],
                )
            except ProfileError as error:
                _clear_takeover_claim_if_token(repo, container, claim["token"])
                print(f"[dev] {error}", file=sys.stderr, flush=True)
                return 1
        # Under the record lock: recheck replacement (any token change,
        # detached records included) and recheck the completed result —
        # a previous winner may have published and cleared its claim
        # between this stop's earlier result read and its election win —
        # then record the claim as started and spawn the down-child, all
        # before the lock is released.
        down_child = None
        abort = None
        early_code = None
        try:
            with record_lock(repo, container):
                current_owner = read_teardown_owner(repo, container)
                # Completed-result recheck first: a previous owner's outcome
                # is preserved per-token even if a replacement has since
                # claimed the record, and this stop must propagate it
                # instead of reporting the replacement's clean slate.
                if token:
                    final = read_teardown_result(repo, container, token)
                    if final is not None:
                        early_code = final
                    else:
                        shim_result = read_teardown_result(repo, container, f"{token}#down")
                        if shim_result is not None:
                            early_code = failed_code or (read_failed_code(repo, container, token) if token else 0) or (startup_failure(repo, container) if include_failure else 0) or shim_result
                        elif current_owner is not None and current_owner["token"] == token and current_owner["publish_failed"]:
                            early_code = 1
                if early_code is None:
                    if current_owner is not None and current_owner["token"] != token:
                        abort = "replaced"
                    else:
                        claim = {**claim, "down_started": True}
                        if not _write_takeover_claim(repo, container, claim):
                            abort = "claimwrite"
                        else:
                            down_child = spawn_down_child(repo, container, claim["token"])
                            _write_takeover_claim(repo, container, {**claim, "down_pid": down_child.pid, "down_pid_start": None})
                            shim_start = process_start_token(down_child.pid) if isinstance(down_child.pid, int) else None
                            if shim_start is not None:
                                _write_takeover_claim(repo, container, {**claim, "down_pid": down_child.pid, "down_pid_start": shim_start})
        except ProfileError as error:
            _clear_takeover_claim_if_token(repo, container, claim["token"])
            print(f"[dev] {error}", file=sys.stderr, flush=True)
            return 1
        if abort == "replaced":
            _clear_takeover_claim_if_token(repo, container, claim["token"])
            return 0
        if abort == "claimwrite":
            _clear_takeover_claim_if_token(repo, container, claim["token"])
            print(f"[dev] could not record the takeover claim for `{container}`; refusing an uncoordinated `down`", file=sys.stderr, flush=True)
            return 1
        if early_code is not None:
            _clear_takeover_claim_if_token(repo, container, claim["token"])
            return early_code
        down_code = wait_down_child(down_child)
        code = down_code
        if include_failure:
            code = failed_code or (read_failed_code(repo, container, token) if token else 0) or startup_failure(repo, container) or code
        published = True
        if token and token != claim["token"]:
            published = publish_teardown_result(repo, container, token, code)
        published = publish_teardown_result(repo, container, claim["token"], code) and published
        if not published:
            # Keep the claim with its failure marker: joiners surface this
            # failure instead of electing a second, silent teardown.
            _write_takeover_claim(repo, container, {**claim, "publish_failed": True})
            print(f"[dev] the teardown result for `{container}` could not be recorded", file=sys.stderr, flush=True)
            return 1
        _clear_takeover_claim_if_token(repo, container, claim["token"])
        # The owner record stays: a concurrent stop that starts late finds
        # the run token there and the result published under it, instead of
        # electing a second teardown. The next run's claim overwrites it.
        return code


def stop_stack(repo: Path, container: str, tui: str) -> int:
    """Stop the managed run, then leave exactly one owner to stop the profile.

    The run's supervisor owns the session's panes; the profile's containers
    and host listeners belong to the environment. Stopping only the profile
    leaves the run's supervisor behind, and stopping only the run leaves the
    stack up.

    Exactly one teardown owner tears the profile down per checkout,
    environment and run. A live attached wrapper (recorded by `run_dev`)
    owns that teardown: this stop requests the managed stop, then joins the
    wrapper's cleanup and propagates its recorded result, without issuing a
    second `down` that would race the wrapper for Effigy's environment
    gate. With no live wrapper -- a detached run, or a wrapper that is
    absent or dead -- this stop owns the cleanup and runs `down` once. A
    recorded owner whose PID is dead or reused, or whose token a
    replacement run has overwritten, is not a live owner.
    """
    before = read_teardown_owner(repo, container)
    before_live = _owner_is_live(before)
    run = subprocess.run(
        ["effigy", "--repo", str(repo), tui, "stop"],
        env=nested_environment(), check=False, capture_output=True, text=True,
    )
    if run.returncode != 0:
        detail = (run.stderr.strip() or run.stdout.strip()).splitlines()
        print(f"[dev] no live `{tui}` run to stop{': ' + detail[-1] if detail else ''}", file=sys.stderr, flush=True)
    after = read_teardown_owner(repo, container)
    if after and before is None:
        # This stop saw no run, and a replacement run (attached or
        # detached) claimed the checkout while the managed stop was in
        # flight: leave its stack alone. A stop that wants that run's
        # cleanup is a later, separate stop. When `before` exists and the
        # token changed, fall through instead: joining/rechecking the old
        # run below propagates its preserved outcome, and the takeover
        # recheck refuses to touch the replacement's stack.
        return 0
    token = (before or after)["token"] if (before or after) else None
    if before_live and before is not None:
        try:
            joined = join_teardown_owner(repo, container, before)
        except ProfileError as error:
            print(f"[dev] {error}", file=sys.stderr, flush=True)
            return 1
        if joined is not None:
            return joined
        # The owner died, its PID was reused, or a replacement took over
        # without recording a result. A live replacement owns the stack;
        # anything else means this stop takes over the one teardown.
        current = read_teardown_owner(repo, container)
        if current is not None and token and current["token"] != token:
            return _preserved_outcome(repo, container, before) or 0
        if token:
            recorded = read_teardown_result(repo, container, token)
            if recorded is not None:
                return recorded
        return _take_over_teardown(
            repo, container, token, include_failure=True,
            failed_code=_failed_code_snapshot(repo, container, before),
        )
    if before is not None and token:
        recorded = _preserved_outcome(repo, container, before)
        if recorded is not None:
            return recorded
    return _take_over_teardown(
        repo, container, token,
        include_failure=bool(before and before.get("headless")),
        failed_code=_failed_code_snapshot(repo, container, before),
    )


def vault_status(repo: Path) -> str | None:
    """`locked`, `unlocked`, or None when the doctor report can't say.

    Detached from the terminal: on a TTY, `secrets doctor` asks for the
    passphrase itself and then reports the vault as unlocked.
    """
    result = subprocess.run(
        ["effigy", "--repo", str(repo), "--json", "secrets", "doctor"],
        capture_output=True, text=True, timeout=120, check=False,
        env=nested_environment(), stdin=subprocess.DEVNULL, start_new_session=True,
    )
    try:
        return json.loads(result.stdout)["result"]["vault_state"]["status"]
    except (ValueError, KeyError, TypeError):
        return None


def ensure_vault_unlocked(repo: Path) -> int:
    """Ask for the vault passphrase before the TUI, not inside a tab.

    The TUI's services tab runs `dev:hybrid` as its own Effigy invocation,
    and only a task named `dev` gets prompt-free local-dev access, so a
    locked vault would prompt inside the tab. `secrets unlock` seals the
    local credential nested runs use; it stays until `effigy secrets lock`.
    """
    if vault_status(repo) != "locked":
        return 0
    print("[dev] the vault is locked; unlocking it before the TUI opens"
          " (`effigy secrets lock` locks it again)", flush=True)
    return subprocess.run(
        ["effigy", "--repo", str(repo), "secrets", "unlock"], env=nested_environment(), check=False,
    ).returncode


def run_session(
    repo: Path, container: str, start: str, idle=signal.pause, headless: bool | None = None
) -> int:
    """The TUI's services tab: start the profile, show its hosts, then idle.

    It never stops the stack; `run_dev` does that after the TUI exits, and
    `stop_stack` does it for a detached run. Under `--headless` the same
    lines are the run's ready signal: the `[dev] ready` line means every
    listener answered.

    A failed start is recorded for `run_dev` either way. Headless, this tab
    then exits promptly with the failure (its `shutdown_on_exit` ends the
    run) instead of idling: nobody is watching a terminal to quit. In the
    interactive TUI it stays on screen until the operator quits.
    """
    failure: list[int] = []

    def on_term(*_args) -> None:
        sys.exit(failure[0] if failure else 0)

    signal.signal(signal.SIGTERM, on_term)
    result = subprocess.run(["effigy", "--repo", str(repo), start], env=nested_environment(), check=False)
    if result.returncode == 0:
        hosts = effigy(repo, "container", container, "hosts")
        print(hosts.stdout.rstrip(), flush=True)
        print("\n[dev] ready; quit the TUI, or stop the run, to stop the stack", flush=True)
    else:
        code = result.returncode if 1 <= result.returncode <= 255 else 1
        failure.append(code)
        record_startup_failure(repo, container, code)
        print(f"\n[dev] `{start}` failed (exit {result.returncode}); quit to stop what started", flush=True)
        if session_headless(os.environ, headless):
            return code
    while True:
        idle()


def host_process_log(repo: Path, container: str, process: str) -> Path | None:
    """Newest log Effigy wrote for `process`, or None before it starts.

    Logs sit at `<root>/<scope>/<process>.log`. Beside them Effigy keeps
    per-process temp directories whose entries come and go while a build runs,
    so a recursive walk can fail on a file that vanished between listing and
    stat; look only one level down and skip any log that disappears.
    """
    root = repo / ".effigy" / "runtime" / "host-processes" / container
    newest: tuple[float, Path] | None = None
    try:
        candidates = [root / f"{process}.log", *root.glob(f"*/{process}.log")]
    except OSError:
        return None
    for path in candidates:
        try:
            modified = path.stat().st_mtime
        except OSError:
            continue
        if newest is None or modified >= newest[0]:
            newest = (modified, path)
    return newest[1] if newest else None


LOG_RESTART_MARKER = "\u2026 log restarted \u2026\n"


def _file_identity(stat_result) -> tuple:
    return (stat_result.st_dev, stat_result.st_ino)


def follow_log(repo: Path, container: str, process: str, out=sys.stdout, sleep=time.sleep, forever=True) -> None:
    """Stream one host process's output from the moment the tab opens.

    The opened file's ``(st_dev, st_ino)`` identity is tracked alongside the
    byte offset, and new bytes are read from the same opened descriptor
    whose identity was checked, so a path replacement (Effigy quarantines
    the old untrusted log under a new inode before a sanitized generation
    starts) never mixes pre- and post-cutover bytes.  A descriptor that
    races a cutover already announced this poll is stale, never read: the
    next poll reads the observed file under the single emitted marker.
    On an identity change
    or an observed shrink the offset resets to zero and exactly one
    ``\u2026 log restarted \u2026`` gap line is emitted before the new bytes.

    Limit: an in-place truncate followed by a fast append that regrows past
    the saved offset, all under the same inode between two polls, is
    indistinguishable by size/inode alone and is not treated as a restart.
    That variant needs an explicit generation/cutover signal; Effigy
    quarantines under a new inode, so the identity rule covers it.

    Only complete UTF-8 sequences are decoded across polls: a trailing
    partial code point is held for the next read instead of emitting a
    replacement character.  Truly invalid bytes still decode with the
    existing ``replace`` behavior.  The incremental decoder buffers at most
    the bytes of one incomplete sequence, so pending state stays bounded.
    """
    log = host_process_log(repo, container, process)
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    identity = None
    offset = 0
    if log:
        try:
            identity = _file_identity(log.stat())
            offset = log.stat().st_size
        except OSError:
            identity = None
            offset = 0
    else:
        print(f"[dev] waiting for `{process}` to start...", file=out, flush=True)
    while True:
        log = host_process_log(repo, container, process) or log
        if log and log.exists():
            try:
                path_stat = log.stat()
            except OSError:
                path_stat = None
            if path_stat is not None:
                path_identity = _file_identity(path_stat)
                announced = False
                previous = identity
                if identity is None:
                    identity = path_identity
                elif path_identity != identity or path_stat.st_size < offset:
                    identity = path_identity
                    offset = 0
                    decoder.reset()
                    out.write(LOG_RESTART_MARKER)
                    out.flush()
                    announced = True
                try:
                    handle = log.open("rb")
                except OSError:
                    pass
                else:
                    with handle:
                        try:
                            live_stat = os.fstat(handle.fileno())
                        except OSError:
                            live_stat = None
                        if live_stat is not None:
                            live_identity = _file_identity(live_stat)
                            skip_read = False
                            if live_identity != identity:
                                if announced and live_identity == previous:
                                    # The open raced a path cutover that this
                                    # poll already announced: the descriptor
                                    # is the pre-cutover generation. Never
                                    # emit it; the next poll reads the file
                                    # the path now shows, with this poll's
                                    # single marker covering the gap.
                                    skip_read = True
                                else:
                                    identity = live_identity
                                    offset = 0
                                    decoder.reset()
                                    if not announced:
                                        out.write(LOG_RESTART_MARKER)
                                        out.flush()
                                        announced = True
                            elif live_stat.st_size < offset:
                                offset = 0
                                decoder.reset()
                                if not announced:
                                    out.write(LOG_RESTART_MARKER)
                                    out.flush()
                                    announced = True
                            if not skip_read and live_stat.st_size > offset:
                                handle.seek(offset)
                                chunk = handle.read(live_stat.st_size - offset)
                                offset += len(chunk)
                                text = decoder.decode(chunk, final=False)
                                if text:
                                    out.write(text)
                                    out.flush()
        if not forever:
            return
        sleep(0.25)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("exec")
    run.add_argument("container")
    run.add_argument("--self", choices=("front", "admin"))
    run.add_argument("argv", nargs=argparse.REMAINDER)
    boot = commands.add_parser("bootstrap")
    boot.add_argument("container")
    test = commands.add_parser("test")
    test.add_argument("container")
    test.add_argument("--task", default="")
    test.add_argument("--timeout", type=int, required=True)
    test.add_argument("--database-only", action="store_true")
    dev = commands.add_parser("dev")
    dev.add_argument("container")
    dev.add_argument("--tui", required=True)
    session = commands.add_parser("session")
    session.add_argument("container")
    session.add_argument("--start", required=True)
    follow = commands.add_parser("follow")
    follow.add_argument("container")
    follow.add_argument("process")
    down_child = commands.add_parser("_down_child")
    down_child.add_argument("--repo", required=True)
    down_child.add_argument("container")
    down_child.add_argument("token")
    down_child.add_argument("--quiet", action="store_true")
    # `dev` takes whatever followed `effigy dev` (`--headless`, `stop`, `logs api`)
    # after its own options; those are the run's arguments, not ours, so they
    # arrive as the leftovers. Every other command takes none.
    args, leftovers = parser.parse_known_args(argv)
    if leftovers and args.command != "dev":
        parser.error(f"unrecognized arguments: {' '.join(leftovers)}")

    env = dict(os.environ)
    if args.command == "_down_child":
        return run_down_child(Path(args.repo), args.container, args.token, quiet=args.quiet)
    repo = repo_root()
    if args.command == "bootstrap":
        bootstrap(repo, args.container, env)
        return 0
    if args.command == "test":
        return run_test(repo, args.container, args.task, args.timeout, env, args.database_only)
    if args.command == "dev":
        return run_dev(repo, args.container, args.tui, tuple(leftovers))
    if args.command == "session":
        return run_session(repo, args.container, args.start)
    if args.command == "follow":
        follow_log(repo, args.container, args.process)
        return 0

    command = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
    if not command:
        raise ProfileError("usage: profile_env.py exec <container> [--self ROLE] -- COMMAND...")
    env.update(resolved_environment(repo, args.container, env, wait=True))
    if args.self:
        env["EFFIGY_PROFILE_PUBLIC_URL"] = env[f"EFFIGY_PROFILE_{args.self.upper()}_PUBLIC_URL"]
    os.execvpe(command[0], command, env)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ProfileError as error:
        print(f"profile: {error}", file=sys.stderr)
        sys.exit(1)
