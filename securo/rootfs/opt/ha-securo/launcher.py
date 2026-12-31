"""Run the upstream Securo stack inside one Supervisor-managed container."""

import json
import os
import pwd
import secrets
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

from settings import render_nginx, validate_options

DATA = Path("/data")
RUN = Path("/run/securo")
PG = "/usr/lib/postgresql/17/bin/"
STOP = threading.Event()
CHILDREN = []
# Never pass HA Supervisor credentials to Securo or its child processes.
BASE_ENV = {key: os.environ[key] for key in ("PATH", "LANG", "TZ") if key in os.environ}
BASE_ENV.update(PYTHONPATH="/app", PYTHONUNBUFFERED="1", PYTHONDONTWRITEBYTECODE="1")


def log(message):
    print(f"[ha-securo] {message}", flush=True)


def identity(user):
    account = pwd.getpwnam(user)
    return {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": []}


def directory(path, user, mode=0o700):
    path.mkdir(parents=True, exist_ok=True)
    account = pwd.getpwnam(user)
    # Persistent app directories are writable by an unprivileged service. Never
    # follow a substituted symlink during the next root-owned startup.
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchown(fd, account.pw_uid, account.pw_gid)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def start(name, args, user=None, env=None, **kwargs):
    if STOP.is_set():
        raise InterruptedError("Shutdown requested")
    process = subprocess.Popen(
        args, cwd="/app", env=env or BASE_ENV, start_new_session=True,
        **(identity(user) if user else {}), **kwargs,
    )
    CHILDREN.append((name, process))
    return process


def assert_running():
    if STOP.is_set():
        raise InterruptedError("Shutdown requested")
    for name, process in CHILDREN:
        if process.poll() is not None:
            raise RuntimeError(f"{name} exited unexpectedly (status {process.returncode})")


def command(args, user=None, env=None, input_text=None, timeout=300):
    """Track one-shot commands too so SIGTERM during initialization is safe."""
    process = start("initialization", args, user, env, stdin=subprocess.PIPE if input_text else None)
    try:
        process.communicate(input=input_text.encode() if input_text else None, timeout=timeout)
        if process.returncode:
            # Do not echo argv/stdin: a database command may contain secrets.
            raise RuntimeError(f"Initialization command failed (status {process.returncode})")
    finally:
        if process.poll() is not None:
            CHILDREN.remove(("initialization", process))
    if STOP.is_set():
        raise InterruptedError("Shutdown requested")


def wait_for(check, name, timeout=180):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        assert_running()
        if check():
            return
        STOP.wait(1)
    raise RuntimeError(f"Timed out waiting for {name}")


def probe(args):
    return subprocess.run(args, env=BASE_ENV, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=3).returncode == 0


def api_ready():
    try:
        with urllib.request.urlopen("http://127.0.0.1:8000/api/health", timeout=3) as response:
            return response.status == 200
    except (OSError, TimeoutError):
        return False


def load_secrets():
    path = DATA / "secrets.json"
    if not path.exists():
        if (DATA / "postgres/PG_VERSION").exists():
            raise ValueError("secrets.json is missing from an existing installation; restore a full backup")
        values = {"database_password": secrets.token_hex(32), "secret_key": secrets.token_hex(32)}
        temporary = DATA / "secrets.json.tmp"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(values, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    path.chmod(0o600)
    values = json.loads(path.read_text(encoding="utf-8"))
    for key in ("database_password", "secret_key"):
        value = values.get(key, "")
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("Invalid secrets.json; restore it from backup")
    return values


def initialize_database(values):
    pgdata = DATA / "postgres"
    directory(pgdata, "postgres")
    directory(RUN / "postgres", "postgres", 0o755)
    version = pgdata / "PG_VERSION"
    if not version.exists():
        if any(pgdata.iterdir()):
            raise ValueError("Incomplete PostgreSQL directory; restore backup rather than overwrite data")
        command([PG + "initdb", "-D", str(pgdata), "--auth-local=peer", "--auth-host=scram-sha-256",
                 "--encoding=UTF8", "--locale=C.UTF-8"], user="postgres")
    if version.read_text().strip() != "17":
        raise ValueError("PostgreSQL major version changed; a database migration is required")
    start("postgres", [PG + "postgres", "-D", str(pgdata), "-k", str(RUN / "postgres"),
                       "-c", "listen_addresses=127.0.0.1", "-c", "jit=off"], user="postgres")
    wait_for(lambda: probe([PG + "pg_isready", "-h", str(RUN / "postgres"), "-U", "postgres"]), "PostgreSQL")
    psql = [PG + "psql", "-h", str(RUN / "postgres"), "-U", "postgres", "-v", "ON_ERROR_STOP=1"]
    # The password is generated hex, passed via stdin, and never included in argv/logs.
    command(psql + ["-d", "postgres"], user="postgres", input_text=(
        "SELECT 'CREATE ROLE securo LOGIN' WHERE NOT EXISTS "
        "(SELECT FROM pg_roles WHERE rolname = 'securo')\\gexec\n"
        f"ALTER ROLE securo PASSWORD '{values['database_password']}';\n"
        "SELECT 'CREATE DATABASE securo OWNER securo' WHERE NOT EXISTS "
        "(SELECT FROM pg_database WHERE datname = 'securo')\\gexec\n"
    ))
    # Migrations require pgvector; install as postgres, not by granting the API superuser.
    command(psql + ["-d", "securo"], user="postgres",
            input_text="CREATE EXTENSION IF NOT EXISTS vector;\n")


def shutdown():
    # Reverse startup order: stop HTTP, workers, API, Redis; PostgreSQL is last.
    deadline = time.monotonic() + 100
    for name, process in reversed(CHILDREN):
        if process.poll() is not None:
            continue
        sig = signal.SIGINT if name == "postgres" else signal.SIGTERM
        try:
            # Let the Celery parent drain prefork jobs before signaling children.
            if name == "worker":
                process.send_signal(sig)
            else:
                os.killpg(process.pid, sig)
            process.wait(timeout=min(30, max(0.1, deadline - time.monotonic())))
        except subprocess.TimeoutExpired:
            log(f"Force-stopping {name} after shutdown timeout")
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        except ProcessLookupError:
            pass


def on_signal(signum, frame):
    STOP.set()
    # An initialization process may be blocking communicate(); interrupt it too.
    for name, process in CHILDREN:
        if name == "initialization" and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass


def main():
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    options = validate_options(json.loads((DATA / "options.json").read_text(encoding="utf-8")))
    RUN.mkdir(parents=True, exist_ok=True)
    # Validate the PEM pair before starting any service; never downgrade silently to HTTP.
    template = Path("/etc/securo/nginx.conf.template").read_text(encoding="utf-8")
    (RUN / "nginx.conf").write_text(render_nginx(options, template), encoding="utf-8")
    command(["nginx", "-t", "-c", str(RUN / "nginx.conf")])
    values = load_secrets()
    directory(DATA / "securo", "securo", 0o750)
    for name in ("attachments", "backups", "agent_knowledge", "embedding_models", "celery"):
        directory(DATA / "securo" / name, "securo")
    link = Path("/app/data")
    if not link.is_symlink():
        if link.exists():
            # Never delete unexpected upstream files.
            link.rmdir()
        link.symlink_to(DATA / "securo", target_is_directory=True)
    initialize_database(values)
    directory(DATA / "redis", "redis")
    start("redis", ["redis-server", "--bind", "127.0.0.1", "--protected-mode", "yes",
                    "--dir", str(DATA / "redis"), "--appendonly", "yes", "--save", ""], user="redis")
    wait_for(lambda: probe(["redis-cli", "ping"]), "Redis")
    env = dict(BASE_ENV, HOME="/data/securo", DATABASE_URL=(
        f"postgresql+asyncpg://securo:{values['database_password']}@127.0.0.1:5432/securo"
    ), SECRET_KEY=values["secret_key"], REQUIRE_SECRET_KEY="true", DEBUG="false",
        FRONTEND_URL=options["frontend_url"], REDIS_URL="redis://127.0.0.1:6379/0",
        TRUSTED_PROXY_HOPS="1", TRUSTED_PROXY_NETWORKS="127.0.0.1/32",
        STORAGE_LOCAL_PATH="/app/data/attachments", AGENTS_ENABLED="false", PLUGINS_ENABLED="false",
        AGENTS_KNOWLEDGE_STORAGE_PATH="/app/data/agent_knowledge", DB_JIT="off")
    log("Applying Securo database migrations")
    command(["alembic", "upgrade", "head"], user="securo", env=env, timeout=900)
    start("api", ["uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000",
                  # Securo itself processes forwarded IPs; avoid applying trust twice.
                  "--no-proxy-headers", "--no-access-log", "--log-level", options["log_level"]],
          user="securo", env=env)
    wait_for(api_ready, "Securo API")
    start("worker", ["celery", "-A", "app.worker", "worker", "--loglevel", options["log_level"],
                     "--concurrency", str(options["worker_concurrency"])], user="securo", env=env)
    start("beat", ["celery", "-A", "app.worker", "beat", "--loglevel", options["log_level"],
                   "--schedule", "/data/securo/celery/beat", "--pidfile="], user="securo", env=env)
    start("nginx", ["nginx", "-c", str(RUN / "nginx.conf"), "-g", "daemon off;"])
    log("Securo started; open the configured frontend_url")
    while not STOP.wait(1):
        assert_running()


if __name__ == "__main__":
    status = 0
    try:
        main()
    except InterruptedError:
        pass
    except Exception as exc:
        log(f"Startup/runtime error: {exc}")
        status = 1
    finally:
        shutdown()
    sys.exit(status)