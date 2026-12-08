import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

IMAGE = "docker.io/library/postgres@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f"
POSTGRES_PORT = "5432/tcp"
FIXTURE_ENV = {"POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"}
RUNTIME_ENV = {"HOME", "HOSTNAME", "container"}
INSPECT = """{
  "image": {{json .Image}},
  "user": {{json .Config.User}},
  "privileged": {{json .HostConfig.Privileged}},
  "ports": {{json .NetworkSettings.Ports}},
  "network": {{json .HostConfig.NetworkMode}},
  "mounts": [{{range $i, $m := .Mounts}}{{if $i}},{{end}}{"type":{{json $m.Type}},"destination":{{json $m.Destination}}}{{end}}]
}"""
ENV_NAMES = '{{range .Config.Env}}{{println (index (split . "=") 0)}}{{end}}'


def command(engine, *args, **kwargs):
    """Run a container engine command and propagate a failed exit status."""
    return subprocess.run([engine, *args], check=True, **kwargs)


def wait_ready(engine, name):
    """Bound the wait for PostgreSQL to accept local connections."""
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
    """Create a disposable observer role with access to activity statistics."""
    source = f"CREATE ROLE observer LOGIN PASSWORD '{password}'; GRANT pg_read_all_stats TO observer;"
    command(
        engine, "exec", "-i", name, "psql", "-v", "ON_ERROR_STOP=1", "-U",
        "fixture", "-d", "fixture", input=source, text=True, capture_output=True,
    )


def inspect(engine, kind, name, template):
    """Retrieve only the explicitly selected fields from the container engine."""
    return command(engine, kind, "inspect", "--format", template, name, capture_output=True, text=True).stdout.strip()


def fixture_process(engine, name):
    """Verify the fixture runs without root, capabilities, or privilege escalation."""
    keys = {"Uid", "CapEff", "CapBnd", "NoNewPrivs"}
    result = command(engine, "exec", name, "cat", "/proc/1/status", capture_output=True, text=True)
    fields = {key: value.strip() for key, _, value in (line.partition(":") for line in result.stdout.splitlines()) if key in keys}
    if not all(map(int, fields["Uid"].split())) or int(fields["CapEff"], 16) or int(fields["CapBnd"], 16) or fields["NoNewPrivs"] != "1":
        raise RuntimeError("PostgreSQL process violates the approved privilege controls")
    return fields


def fixture_network(details):
    """Verify the loopback publication, network isolation, and permitted data mounts."""
    ports = details["ports"]
    bindings = ports.get(POSTGRES_PORT) or []
    if set(ports) != {POSTGRES_PORT} or len(bindings) != 1 or bindings[0]["HostIp"] != "127.0.0.1":
        raise RuntimeError("PostgreSQL fixture must publish only its loopback endpoint")
    if details["network"] in ("host", "none") or details["network"].startswith("container:"):
        raise RuntimeError("PostgreSQL fixture requires its own network namespace")
    if any(mount["type"] != "volume" or mount["destination"] != "/var/lib/postgresql" for mount in details["mounts"]):
        raise RuntimeError("PostgreSQL fixture has an unauthorized mount")


def fixture_evidence(engine, name):
    """Validate the live fixture and log selected fields without environment values."""
    details = json.loads(inspect(engine, "container", name, INSPECT))
    expected_image = inspect(engine, "image", IMAGE, "{{.Id}}")
    if details["image"].removeprefix("sha256:") != expected_image.removeprefix("sha256:"):
        raise RuntimeError("PostgreSQL fixture image differs from the approved digest")
    if details["privileged"] or details["user"] != "postgres":
        raise RuntimeError("PostgreSQL fixture must run as the unprivileged postgres user")
    fixture_network(details)
    image_env = set(inspect(engine, "image", IMAGE, ENV_NAMES).splitlines())
    container_env = set(inspect(engine, "container", name, ENV_NAMES).splitlines())
    if container_env - image_env - RUNTIME_ENV != FIXTURE_ENV:
        raise RuntimeError("Unexpected environment names in the PostgreSQL fixture")
    evidence = json.dumps({"approved_image": IMAGE, **details, "process": fixture_process(engine, name),
                           "injected_environment_names": sorted(FIXTURE_ENV), "observer_credential": "test process only"},
                          sort_keys=True)
    if path := os.environ.get("HALTWITNESS_FIXTURE_EVIDENCE"):
        Path(path).write_text(evidence + "\n", encoding="utf-8")
    print(evidence, flush=True)


def environment(engine, name, password, observer):
    """Pass the disposable application and observer credentials to the test process."""
    ports = command(engine, "port", name, POSTGRES_PORT, capture_output=True, text=True)
    address = ports.stdout.splitlines()[0].strip()
    return dict(
        os.environ,
        HW_TEST_PG_ADDRESS=address,
        HW_TEST_APP_DSN=f"postgres://fixture:{quote(password)}@{address}/fixture?sslmode=disable",
        HW_TEST_OBSERVER_DSN=f"postgres://observer:{quote(observer)}@{address}/fixture?sslmode=disable",
    )


def integration(args):
    """Run Go integration tests against the pinned PostgreSQL fixture and guarantee teardown."""
    engine = os.environ.get("CONTAINER_ENGINE") or shutil.which("podman") or shutil.which("docker")
    if not engine:
        raise RuntimeError("Install Podman or Docker to run the real PostgreSQL integration")
    name = "haltwitness-integration-" + secrets.token_hex(6)
    password, observer = secrets.token_hex(16), secrets.token_hex(16)
    runtime_flags = ["--http-proxy=false"] if os.path.basename(engine) == "podman" else []
    command(
        engine, "run", "--detach", "--rm", "--label", "io.haltwitness.owner=integration",
        "--name", name, "--user", "postgres", "--cap-drop", "all", "--security-opt", "no-new-privileges",
        *runtime_flags, "--publish", "127.0.0.1::5432", "--env", "POSTGRES_USER=fixture",
        "--env", f"POSTGRES_PASSWORD={password}", "--env", "POSTGRES_DB=fixture", IMAGE,
        capture_output=True,
    )
    try:
        wait_ready(engine, name)
        fixture_evidence(engine, name)
        observe_role(engine, name, observer)
        return subprocess.run(["go", "test", "./...", *args], env=environment(engine, name, password, observer)).returncode
    finally:
        command(engine, "stop", "--time", "4", name, capture_output=True)


if __name__ == "__main__":
    sys.exit(integration(sys.argv[1:]))
