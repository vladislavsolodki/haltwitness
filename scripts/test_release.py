import contextlib
import io
from pathlib import Path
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
            destination = Path(work)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                release.main(destination, platform)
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

    def test_dirty_source_is_rejected(self):
        """Require the release entry point to reject an uncommitted source tree."""
        with tempfile.TemporaryDirectory() as work, patch.object(release, "command", side_effect=["revision\n", b" M file"]):
            with self.assertRaisesRegex(RuntimeError, "clean committed"):
                release.main(Path(work), "linux-amd64")
