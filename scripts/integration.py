import os
import secrets
import shutil
import subprocess
import sys
import time
from urllib.parse import quote

IMAGE = "docker.io/library/postgres@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f"


def command(engine, *args, **kwargs):
    return subprocess.run([engine, *args], check=True, **kwargs)


def wait_ready(engine, name):
    until = time.monotonic() + 30
    while time.monotonic() < until:
        result = subprocess.run(
            [engine, "exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "fixture"],
            capture_output=True,
        )
        if result.returncode == 0:
            return
        time.sleep(0.1)
    raise RuntimeError("The isolated PostgreSQL fixture did not become ready")


def observe_role(engine, name, password):
    source = f"CREATE ROLE observer LOGIN PASSWORD '{password}'; GRANT pg_read_all_stats TO observer;"
    command(
        engine, "exec", "-i", name, "psql", "-v", "ON_ERROR_STOP=1", "-U",
        "fixture", "-d", "fixture", input=source, text=True, capture_output=True,
    )


def environment(engine, name, password, observer):
    ports = command(engine, "port", name, "5432/tcp", capture_output=True, text=True)
    address = ports.stdout.splitlines()[0].strip()
    return dict(
        os.environ,
        HW_TEST_PG_ADDRESS=address,
        HW_TEST_APP_DSN=f"postgres://fixture:{quote(password)}@{address}/fixture?sslmode=disable",
        HW_TEST_OBSERVER_DSN=f"postgres://observer:{quote(observer)}@{address}/fixture?sslmode=disable",
    )


def integration(args):
    engine = os.environ.get("CONTAINER_ENGINE") or shutil.which("podman") or shutil.which("docker")
    if not engine:
        raise RuntimeError("Install Podman or Docker to run the real PostgreSQL integration")
    name = "haltwitness-integration-" + secrets.token_hex(6)
    password, observer = secrets.token_hex(16), secrets.token_hex(16)
    command(
        engine, "run", "--detach", "--rm", "--label", "io.haltwitness.owner=integration",
        "--name", name, "--user", "postgres", "--cap-drop", "all", "--security-opt", "no-new-privileges",
        "--publish", "127.0.0.1::5432", "--env", "POSTGRES_USER=fixture",
        "--env", f"POSTGRES_PASSWORD={password}", "--env", "POSTGRES_DB=fixture", IMAGE,
        capture_output=True,
    )
    try:
        wait_ready(engine, name)
        observe_role(engine, name, observer)
        return subprocess.run(["go", "test", "./...", *args], env=environment(engine, name, password, observer)).returncode
    finally:
        command(engine, "stop", "--time", "4", name, capture_output=True)


if __name__ == "__main__":
    sys.exit(integration(sys.argv[1:]))
