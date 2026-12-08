import contextlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import release


class ArchiveTests(unittest.TestCase):
    """Exercise native packaging and guard against mismatched or dirty inputs."""
    def test_native_archive_and_integrity_guards(self):
        """Verify packaging from a committed tree and reject incorrect checksums and metadata."""
        run = release.command
        revision = run("git", "rev-parse", "HEAD", text=True).strip()
        system, arch = run("go", "env", "GOHOSTOS", "GOHOSTARCH", text=True).split()
        platform = f"{system}-{arch}"

        def commands(*args, **kwargs):
            """Allow a dirty test checkout while leaving the archive and build subprocesses real."""
            if args[:3] == ("git", "--no-optional-locks", "status"):
                return b""
            return run(*args, **kwargs)

        with tempfile.TemporaryDirectory() as work, patch.object(release, "command", side_effect=commands):
            destination = Path(work) / f"haltwitness-native-{platform}"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                release.cli([str(destination), platform])
            checksum, name = (destination / "SHA256SUMS").read_text().split()
            archive = destination / name
            self.assertIn(f"Native archive verified for {revision} on {platform}", output.getvalue())
            self.assertEqual(release.digest(archive), checksum)
            with self.assertRaisesRegex(RuntimeError, "checksum"):
                release.verify(archive, "invalid", revision, system, arch)
            with self.assertRaisesRegex(RuntimeError, "revision"):
                release.verify(archive, checksum, "different-revision", system, arch)
            with self.assertRaisesRegex(RuntimeError, "metadata"):
                release.verify(archive, checksum, revision, system, "different-arch")
            with self.assertRaisesRegex(RuntimeError, "expected different-platform"):
                release.main(destination, "different-platform")
            with patch.object(release, "PLATFORMS", ((system, arch),)), contextlib.redirect_stdout(io.StringIO()):
                release.cli(["--reproduce", work])

    def test_export_preserves_git_blob_bytes_on_crlf_checkout(self):
        """Protect packaged documents and source fingerprints from Git's checkout conversion."""
        revision = release.command("git", "rev-parse", "HEAD", text=True).strip()
        expected = release.command("git", "show", f"{revision}:README.md")
        with patch.dict(os.environ, GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="core.autocrlf", GIT_CONFIG_VALUE_0="true",
                        GIT_CONFIG_KEY_1="core.eol", GIT_CONFIG_VALUE_1="crlf"):
            raw = release.command("git", "archive", revision)
            fixed = release.export_source(revision)
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            self.assertEqual(archive.extractfile("README.md").read(), expected.replace(b"\n", b"\r\n"))
        with tarfile.open(fileobj=io.BytesIO(fixed)) as archive:
            self.assertEqual(archive.extractfile("README.md").read(), expected)

    def test_download_checks_both_manifest_and_rebuilt_bytes(self):
        """Reject corrupt downloads and self-consistent manifests for different archives."""
        with tempfile.TemporaryDirectory() as work:
            destination = Path(work) / "download"
            destination.mkdir()
            rebuilt = Path(work) / "release.tar.gz"
            rebuilt.write_bytes(b"rebuilt bytes")
            archive = destination / rebuilt.name
            archive.write_bytes(b"different hosted bytes")
            sums = destination / "SHA256SUMS"
            sums.write_bytes(f"{release.digest(rebuilt)}  {archive.name}\n".encode())
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                release.compare_download(destination, rebuilt)
            sums.write_bytes(f"{release.digest(archive)}  {archive.name}\n".encode())
            with self.assertRaisesRegex(RuntimeError, "reproduction mismatch"):
                release.compare_download(destination, rebuilt)

    def test_dirty_source_is_rejected(self):
        """Require the release entry point to reject an uncommitted source tree."""
        with tempfile.TemporaryDirectory() as work, patch.object(release, "command", side_effect=["revision\n", b" M file"]):
            with self.assertRaisesRegex(RuntimeError, "clean committed"):
                release.main(Path(work), "linux-amd64")
