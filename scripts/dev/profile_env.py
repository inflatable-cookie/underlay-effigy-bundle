#!/usr/bin/env python3
"""Environment and lifecycle glue for the opt-in host profiles.

Effigy owns isolation: it scopes hostnames, ports and loopback aliases per
checkout, supervises the managed listeners and reports the effective names
through `effigy container <name> hosts --json`. This helper translates that
report into the variables Underlay apps already read, bootstraps the
profile's object store, and runs the bounded `dev:test` cycle.

    profile_env.py exec <container> [--self ROLE] -- COMMAND...
    profile_env.py hybrid-exec -- COMMAND...
    profile_env.py bootstrap <container>
    profile_env.py test <container> --task SELECTOR --timeout SECS [--database-only]
    profile_env.py session <container>
    profile_env.py down <container> --session SELECTOR
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request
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
# The profiles `hybrid:exec` may target, with the task that starts each. They
# share data and hand over to each other, so only one should be up.
HYBRID_PROFILES = {"hybrid": "dev:hybrid", "hybrid-release": "dev:hybrid:release"}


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


def is_running(status: dict) -> bool:
    """Whether any of the environment's containers is up.

    The status report lists stopped containers too, so a listed service alone
    says nothing.
    """
    for entry in status.get("services", []):
        state = str(entry.get("status", "")).lower()
        if state.split(" ", 1)[0] in ("up", "running") and not state.endswith("(paused)"):
            return True
    return False


def running_profile(repo: Path, profiles: dict[str, str], label: str) -> tuple[str, dict]:
    """The one eligible profile that is up, with its status report.

    Callers include database resets, so anything but exactly one refuses.
    """
    statuses = {name: status_report(repo, name) for name in profiles}
    running = [name for name, status in statuses.items() if is_running(status)]
    if not running:
        starts = " or ".join(f"`effigy {task}`" for task in profiles.values())
        raise ProfileError(f"no {label} profile is running; start one with {starts}")
    if len(running) > 1:
        raise ProfileError(
            f"{' and '.join(running)} {'both' if len(running) == 2 else 'all'} report as running; refusing to choose. "
            "Stop one with `effigy container <name> down`."
        )
    return running[0], statuses[running[0]]


def running_hybrid_profile(repo: Path) -> tuple[str, dict]:
    return running_profile(repo, HYBRID_PROFILES, "hybrid")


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
    repo: Path,
    container: str,
    env: dict[str, str],
    wait: bool = False,
    database_only: bool = False,
    status: dict | None = None,
) -> dict[str, str]:
    database = env.get("EFFIGY_PROFILE_DATABASE")
    if not database:
        raise ProfileError("EFFIGY_PROFILE_DATABASE is not set by the bundle")
    if status is None:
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


def run_session(repo: Path, container: str, env: dict[str, str]) -> None:
    """Bootstrap an already-running environment and keep its workload open."""
    bootstrap(repo, container, env)
    hosts = effigy(repo, "container", container, "hosts")
    if hosts.returncode != 0:
        raise ProfileError(f"could not list hosts for `{container}`:\n{hosts.stderr.strip()}")
    print(hosts.stdout.rstrip(), flush=True)
    print("[dev] ready", flush=True)
    while True:
        signal.pause()


def stop_profile(repo: Path, container: str, session: str) -> int:
    """Give a managed run its own stop path, including interrupted runs."""
    status = effigy(repo, "--json", session, "status")
    if status.returncode != 0:
        raise ProfileError(f"could not read `{session}` status:\n{status.stderr.strip()}")
    try:
        envelope = json.loads(status.stdout)
        view = envelope["result"]
        if not envelope.get("ok") or view.get("schema") != "effigy.managed.status.v1":
            raise ValueError("unexpected status schema")
        state = view["state"]
        cleanup = (view.get("run") or {}).get("cleanup")
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ProfileError(f"could not read `{session}` status JSON") from None

    if state in ("starting", "running", "stopping", "interrupted") or cleanup == "incomplete":
        action = (session, "stop")
    elif state == "not-recorded" or (state != "unknown" and cleanup == "complete"):
        action = ("container", container, "down")
    else:
        raise ProfileError(f"cannot determine whether `{session}` owns `{container}`: {state}")
    return subprocess.run(
        ["effigy", "--repo", str(repo), *action], env=nested_environment(), check=False
    ).returncode


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("exec")
    run.add_argument("container")
    run.add_argument("--self", choices=("front", "admin"))
    run.add_argument("argv", nargs=argparse.REMAINDER)
    hybrid = commands.add_parser("hybrid-exec")
    hybrid.add_argument("argv", nargs=argparse.REMAINDER)
    select = commands.add_parser("select")
    select.add_argument("stack")
    select.add_argument("--hybrid", action="store_true")
    select.add_argument("--stack-start", default="dev")
    boot = commands.add_parser("bootstrap")
    boot.add_argument("container")
    test = commands.add_parser("test")
    test.add_argument("container")
    test.add_argument("--task", default="")
    test.add_argument("--timeout", type=int, required=True)
    test.add_argument("--database-only", action="store_true")
    session = commands.add_parser("session")
    session.add_argument("container")
    down = commands.add_parser("down")
    down.add_argument("container")
    down.add_argument("--session", required=True)
    args = parser.parse_args(argv)

    env = dict(os.environ)
    repo = repo_root()
    if args.command == "select":
        profiles = {args.stack: args.stack_start}
        if args.hybrid:
            profiles.update(HYBRID_PROFILES)
        container, _ = running_profile(repo, profiles, "development")
        print(container)
        return 0
    if args.command == "bootstrap":
        bootstrap(repo, args.container, env)
        return 0
    if args.command == "test":
        return run_test(repo, args.container, args.task, args.timeout, env, args.database_only)
    if args.command == "session":
        run_session(repo, args.container, env)
        return 0
    if args.command == "down":
        return stop_profile(repo, args.container, args.session)

    command = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
    if not command:
        raise ProfileError(f"usage: profile_env.py {args.command} ... -- COMMAND...")
    if args.command == "hybrid-exec":
        container, status = running_hybrid_profile(repo)
        # stderr keeps the command's own output clean.
        print(f"profile: using {container}", file=sys.stderr, flush=True)
    else:
        container, status = args.container, None
    env.update(resolved_environment(repo, container, env, wait=True, status=status))
    if args.command == "exec" and args.self:
        env["EFFIGY_PROFILE_PUBLIC_URL"] = env[f"EFFIGY_PROFILE_{args.self.upper()}_PUBLIC_URL"]
    os.execvpe(command[0], command, env)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ProfileError as error:
        print(f"profile: {error}", file=sys.stderr)
        sys.exit(1)
