import contextlib
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
from http.server import ThreadingHTTPServer


VERSION = "1.0.0"
PLATFORMS = (("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64"), ("darwin", "arm64"))
DOCUMENTS = (
    "LICENSE", "THIRD_PARTY_NOTICES.md", "README.md", "CONTRIBUTING.md", "CHANGELOG.md", "SECURITY.md",
    "docs/benchmark.md", "docs/evidence.md", "docs/release.md", "docs/usage.md", "docs/verification.md",
    "examples/concurrent-audit.yml", "examples/concurrent-trusted.yml", "examples/http_service.py", "examples/otlp-policy.yml",
    "examples/termination-policy.yml", "examples/verified.json", "schemas/v1.schema.json",
)


def command(*args, **kwargs):
    """Capture command output with a bounded wait and check its exit status."""
    return subprocess.check_output(args, timeout=180, **kwargs)


def digest(path):
    """Compute the SHA-256 digest of a file's exact bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_fingerprint(root):
    """Hash the sorted content manifest for the exported source tree."""
    manifest = {path.relative_to(root).as_posix(): digest(path) for path in root.rglob("*") if path.is_file()}
    encoded = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    return hashlib.sha256(encoded).hexdigest()


def export_source(revision):
    """Export the committed source with consistent line endings across checkout hosts."""
    # Git archive applies working-tree conversion, including the runner's core.autocrlf setting.
    return command("git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive", revision)


def notices(root, module):
    """Collect license, notice, and patent files for an included component."""
    return {
        f"licenses/{module}/{file.name}": file.read_bytes()
        for file in root.iterdir()
        if file.is_file() and file.name.startswith(("LICENSE", "LICENCE", "NOTICE", "PATENTS", "COPYING"))
    }


def licenses(binary):
    """Resolve notices for the Go toolchain and modules recorded in the executable."""
    modules = command("go", "list", "-m", "-f", "{{.Path}} {{.Dir}}", "all", text=True)
    directories = {}
    for line in modules.splitlines():
        name, path = line.split(" ", 1)
        directories[name] = path
    material = notices(Path(command("go", "env", "GOROOT", text=True).strip()), "go")
    for line in command("go", "version", "-m", binary, text=True).splitlines():
        fields = line.split()
        if fields and fields[0] == "dep":
            upstream = notices(Path(directories[fields[1]]), fields[1])
            if not upstream:
                raise RuntimeError(f"No upstream notice for {fields[1]}")
            material.update(upstream)
    return material


def build(binary, revision, system, arch):
    """Compile a release executable with the target platform and revision embedded."""
    env = dict(os.environ, GOOS=system, GOARCH=arch, CGO_ENABLED="0", GOFLAGS="-mod=readonly",
               GOWORK="off", GOTOOLCHAIN="local", GOAMD64="v1", GOARM64="v8.0")
    flags = f"-s -w -buildid= -X main.version={VERSION} -X main.revision={revision}"
    command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", flags, "-o", binary, "./cmd/haltwitness", env=env)


def package(destination, revision, fingerprint, system, arch):
    """Create a deterministic archive containing the executable, notices, and examples."""
    # Normalize archive metadata so independent builds can be matched to the native job by digest.
    label = f"haltwitness-{VERSION}-{system}-{arch}"
    with tempfile.TemporaryDirectory() as work:
        binary = Path(work) / ("haltwitness.exe" if system == "windows" else "haltwitness")
        build(binary, revision, system, arch)
        files = {path: Path(path).read_bytes() for path in DOCUMENTS}
        files.update(licenses(binary))
        files[binary.name] = binary.read_bytes()
    metadata = {"version": VERSION, "commit": revision, "sourceFingerprint": fingerprint, "platform": f"{system}-{arch}"}
    files["version.json"] = (json.dumps(metadata, sort_keys=True) + "\n").encode()
    archive = destination / (label + ".tar.gz")
    with archive.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w") as tar:
            for name, data in sorted(files.items()):
                entry = tarfile.TarInfo(f"{label}/{name}")
                entry.mode = 0o755 if name == binary.name else 0o644
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
    return archive


def active_audit(binary, directory):
    """Verify that the packaged CLI detects observed work continuing after cancellation."""
    worker = runpy.run_path(str(directory / "examples/http_service.py"))["Worker"]
    with ThreadingHTTPServer(("127.0.0.1", 0), worker) as server, socket.socket() as receiver:
        receiver.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{receiver.getsockname()[1]}"
        server.collector, server.variant, server.event_prefix = f"http://{address}/v1/traces", "continue", "haltwitness."
        command(binary, "init", "--url", f"http://127.0.0.1:{server.server_port}/work", "--receiver", address, cwd=directory)
        receiver.close()
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            audit = subprocess.run(
                [binary, "audit", "haltwitness.yml", "--authorization", "haltwitness-trusted.yml", "--format", "json"],
                cwd=directory, capture_output=True, timeout=15,
            )
        finally:
            server.shutdown()
            thread.join()
    if audit.returncode != 1:
        raise RuntimeError(f"Packaged HTTP audit exited {audit.returncode}: {audit.stderr.decode(errors='replace')}")
    findings = json.loads(audit.stdout)["findings"]
    if not any(row["requirement"] == "stopped" and row["classification"] == "CONFIRMED_VIOLATION" for row in findings):
        raise RuntimeError("Packaged HTTP audit missed delayed termination")


def verify(archive, expected, revision, system, arch):
    """Check an archive's digest, metadata, offline report, and active audit after extraction."""
    if digest(archive) != expected:
        raise RuntimeError("Release archive checksum mismatch")
    with tempfile.TemporaryDirectory() as work, tarfile.open(archive) as tar:
        tar.extractall(work, filter="data")
        directory = Path(work) / archive.name.removesuffix(".tar.gz")
        binary = directory / ("haltwitness.exe" if system == "windows" else "haltwitness")
        if command(binary, "version", text=True).strip() != f"haltwitness {VERSION} ({revision})":
            raise RuntimeError("Packaged CLI revision mismatch")
        manifest = json.loads((directory / "version.json").read_bytes())
        if (manifest["version"], manifest["commit"], manifest["platform"]) != (VERSION, revision, f"{system}-{arch}"):
            raise RuntimeError("Packaged metadata mismatch")
        result = command(binary, "analyze", "examples/verified.json", "--policy", "examples/termination-policy.yml",
                         "--format", "json", cwd=directory)
        (directory / "result.json").write_bytes(result)
        html = command(binary, "report", "result.json", "--format", "html", cwd=directory)
        if b"<html" not in html or b"VERIFIED" not in html:
            raise RuntimeError("Packaged offline analysis or HTML report failed")
        active_audit(binary, directory)
    if digest(archive) != expected:
        raise RuntimeError("Archive changed during packaged verification")


def main(destination, platform):
    """Package and verify a clean committed revision on its native target platform."""
    revision = command("git", "rev-parse", "HEAD", text=True).strip()
    if command("git", "--no-optional-locks", "status", "--porcelain", "--untracked-files=all"):
        raise RuntimeError("Package verification requires a clean committed source tree")
    system, arch = command("go", "env", "GOHOSTOS", "GOHOSTARCH", text=True).split()
    if f"{system}-{arch}" != platform:
        raise RuntimeError(f"Native runner is {system}-{arch}, expected {platform}")
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work, tarfile.open(fileobj=io.BytesIO(export_source(revision))) as tar:
        tar.extractall(work, filter="data")
        with contextlib.chdir(work):
            archive = package(destination, revision, source_fingerprint(Path(".")), system, arch)
    expected = digest(archive)
    verify(archive, expected, revision, system, arch)
    line = f"{expected}  {archive.name}"
    (destination / "SHA256SUMS").write_bytes((line + "\n").encode())
    print(f"Native archive verified for {revision} on {system}-{arch}\n{line}")


def compare_download(directory, rebuilt):
    """Verify the downloaded inner archive against its manifest and independent rebuild."""
    archive = directory / rebuilt.name
    actual = digest(archive)
    if (directory / "SHA256SUMS").read_bytes() != f"{actual}  {archive.name}\n".encode():
        raise RuntimeError(f"Downloaded archive checksum mismatch: {archive.name}")
    expected = digest(rebuilt)
    if actual != expected:
        raise RuntimeError(f"Archive reproduction mismatch for {archive.name}: tested {actual}, rebuilt {expected}")
    print(f"Reproduced tested archive {archive.name}: {actual}", flush=True)


def reproduce(downloads):
    """Independently rebuild every platform archive and compare it with the native job artifact."""
    revision = command("git", "rev-parse", "HEAD", text=True).strip()
    with tempfile.TemporaryDirectory() as work, tarfile.open(fileobj=io.BytesIO(export_source(revision))) as tar:
        source = Path(work) / "source"
        output = Path(work) / "reproduction"
        output.mkdir()
        tar.extractall(source, filter="data")
        fingerprint = source_fingerprint(source)
        with contextlib.chdir(source):
            for system, arch in PLATFORMS:
                rebuilt = package(output, revision, fingerprint, system, arch)
                compare_download(downloads / f"haltwitness-native-{system}-{arch}", rebuilt)


def cli(args):
    """Dispatch native package verification or independent archive reproduction."""
    if args[0] == "--reproduce":
        reproduce(Path(args[1]).resolve())
    else:
        main(Path(args[0]).resolve(), args[1])


if __name__ == "__main__":
    cli(sys.argv[1:])
