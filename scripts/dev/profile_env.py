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
        "PUBLIC_HOST": api.hostname,
        "PUBLIC_SCHEME": "https",
        "PUBLIC_PORT": str(https_port),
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
DOWN_ATTEMPTS = 3
DOWN_RETRY_SECS = 5.0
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
    clear_startup_failure(repo, container)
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
    if not hung_up:
        print(f"[dev] stopping `{container}`...", flush=True)
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL} if hung_up else {}
    down = subprocess.run(
        ["effigy", "--repo", str(repo), "container", container, "down"],
        env=nested_environment(), check=False, **quiet,
    )
    # An explicit stop settles a managed run cleanly even when its start
    # failed, so the recorded failure decides a headless caller's exit.
    failed = startup_failure(repo, container) if headless else 0
    return failed or code or down.returncode


def run_detached(repo: Path, container: str, tui: str, extra: tuple[str, ...]) -> int:
    """Start the run in the background and leave it, and the stack, running.

    A start that fails stops what it started, so a failed `--detach` never
    leaves a half-started stack behind.
    """
    clear_startup_failure(repo, container)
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


def stop_stack(repo: Path, container: str, tui: str) -> int:
    """Stop the managed run, then the profile its services tab started.

    The run's supervisor owns the session's panes; the profile's containers
    and host listeners belong to the environment. Stopping only the profile
    leaves the run's supervisor behind, and stopping only the run leaves the
    stack up, so both go, in that order. A run that is not live is not an
    error.
    """
    run = subprocess.run(
        ["effigy", "--repo", str(repo), tui, "stop"],
        env=nested_environment(), check=False, capture_output=True, text=True,
    )
    if run.returncode != 0:
        detail = (run.stderr.strip() or run.stdout.strip()).splitlines()
        print(f"[dev] no live `{tui}` run to stop{': ' + detail[-1] if detail else ''}", file=sys.stderr, flush=True)
    # A stopped attached run tears the profile down itself, and that teardown
    # can still hold the environment gate when this call arrives. Effigy says a
    # retry once the gate frees is safe, and `down` on a stopped profile is a
    # no-op, so retry rather than report a stack that is in fact coming down.
    for attempt in range(DOWN_ATTEMPTS):
        down = subprocess.run(
            ["effigy", "--repo", str(repo), "container", container, "down"],
            env=nested_environment(), check=False,
        )
        if down.returncode == 0:
            break
        if attempt + 1 < DOWN_ATTEMPTS:
            print("[dev] the profile is still being torn down; retrying", file=sys.stderr, flush=True)
            time.sleep(DOWN_RETRY_SECS)
    return down.returncode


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
    # `dev` takes whatever followed `effigy dev` (`--headless`, `stop`, `logs api`)
    # after its own options; those are the run's arguments, not ours, so they
    # arrive as the leftovers. Every other command takes none.
    args, leftovers = parser.parse_known_args(argv)
    if leftovers and args.command != "dev":
        parser.error(f"unrecognized arguments: {' '.join(leftovers)}")

    env = dict(os.environ)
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
