import contextlib
import io
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import integration
import verify


class CoverageTests(unittest.TestCase):
    """Check coverage, duplication, and failure handling in the verification runner."""
    def test_strict_threshold(self):
        """Require statement coverage to be strictly above 90 percent."""
        with tempfile.TemporaryDirectory() as root:
            data = pathlib.Path(root) / "coverage.out"
            for hit, total, passes in [(91, 100, True), (90, 100, False), (0, 0, False)]:
                with self.subTest(hit=hit):
                    contents = ["mode: atomic"]
                    if total:
                        contents += [f"example/x/a.go:1.1,1.2 {hit} 1", f"example/x/a.go:2.1,2.2 {total - hit} 0"]
                    data.write_text("\n".join(contents))
                    with contextlib.redirect_stdout(io.StringIO()):
                        if passes:
                            verify.coverage(data)
                        else:
                            with self.assertRaises(RuntimeError):
                                verify.coverage(data)

    def test_count_duplicate_ranges_across_files(self):
        """Attribute cloned lines to both affected packages."""
        stats = {"total": {"lines": 2, "duplicatedLines": 1}}
        item = {"start": 2, "end": 2, "name": "sample.go"}
        report = {"statistics": stats, "duplicates": [{"firstFile": item, "secondFile": item}]}
        with tempfile.TemporaryDirectory() as root:
            path = pathlib.Path(root) / "sample.go"
            path.write_text("package p\nvar sample = 1\n")
            with patch.object(verify, "ROOTS", (root,)):
                groups = list(verify.source_groups(report))
            self.assertEqual(groups, [("aggregate", 1, 2), (path.parent, 1, 2)])

    def test_duplication_threshold(self):
        """Reject duplication at the one percent boundary."""
        with tempfile.TemporaryDirectory() as root:
            report = {"statistics": {"total": {"lines": 100, "duplicatedLines": 1}}, "duplicates": []}
            path = pathlib.Path(root)
            (path / "jscpd-report.json").write_text(json.dumps(report))
            with patch.object(verify, "require"), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(RuntimeError):
                    verify.cpd([], path)

    def test_format_violations_stop_verification(self):
        """Stop verification when files require Go formatting."""
        with patch.object(verify.subprocess, "run") as executed:
            executed.return_value.stdout = "main.go\n"
            with self.assertRaisesRegex(RuntimeError, "gofmt"):
                verify.verify(None, None)

    def test_integration_failure_stops_verification(self):
        """Propagate an integration failure before accepting coverage."""
        with (
            patch.object(verify.subprocess, "run") as executed,
            patch.object(verify, "suppressions"),
            patch.object(verify, "complexity"),
            patch.object(verify, "integration", return_value=1),
        ):
            executed.return_value.stdout = ""
            with self.assertRaisesRegex(RuntimeError, "integration|Integration"):
                verify.verify(pathlib.Path("coverage.out"), pathlib.Path("."))


class SuppressionTests(unittest.TestCase):
    """Check that source documentation is allowed and analyzer directives are rejected."""
    def test_only_analyzer_directives_are_rejected(self):
        """Distinguish suppression comments from prose and string literals."""
        examples = (
            ("# Verify the caller receives its own attempt ID.\n", False),
            ('example = "# nosec # noqa NOSONAR"\n', False),
            ("# nosec B101\n", True),
            ("call()  # noqa: E501\n", True),
            ("value = call()  # type: ignore[arg-type]\n", True),
            ("call()  # explanation NOSONAR\n", True),
        )
        with tempfile.TemporaryDirectory() as work, contextlib.chdir(work), patch.object(verify, "require"):
            directory = pathlib.Path("examples")
            directory.mkdir()
            source = directory / "fixture.py"
            for contents, rejected in examples:
                with self.subTest(contents=contents):
                    source.write_text(contents)
                    if rejected:
                        with self.assertRaisesRegex(RuntimeError, "analyzer suppression"):
                            verify.suppressions()
                    else:
                        verify.suppressions()


class ContainerTests(unittest.TestCase):
    """Check runtime availability and the PostgreSQL fixture's isolation requirements."""
    def test_fixture_rejects_unsafe_network_and_mounts(self):
        """Reject unapproved published endpoints, network settings, and mounts."""
        local = {"5432/tcp": [{"HostIp": "127.0.0.1"}]}
        valid = {"ports": local, "network": "bridge", "mounts": []}
        for change in (
            {"ports": {}},
            {"ports": {"5432/tcp": [{"HostIp": "0.0.0.0"}]}},
            {"ports": local | {"8080/tcp": []}},
            {"network": "host"},
            {"network": "container:other"},
            {"mounts": [{"type": "bind", "destination": "/var/lib/postgresql"}]},
            {"mounts": [{"type": "volume", "destination": "/workspace"}]},
        ):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                integration.fixture_network(valid | change)

    def test_fixture_rejects_mismatched_runtime_identity_and_credentials(self):
        """Reject an unexpected image, user, privilege setting, or credential variable."""
        details = {"image": "sha256:abc", "privileged": False, "user": "postgres",
                   "ports": {"5432/tcp": [{"HostIp": "127.0.0.1"}]}, "network": "bridge", "mounts": []}
        for image, options, names in (
            ("different", {}, ""),
            ("abc", {"privileged": True}, ""),
            ("abc", {"user": "root"}, ""),
            ("abc", {}, "UNAUTHORIZED_CREDENTIAL"),
        ):
            with (
                self.subTest(image=image, options=options, names=names),
                patch.object(integration, "inspect", side_effect=[json.dumps(details | options), image, "", names]),
                self.assertRaises(RuntimeError),
            ):
                integration.fixture_evidence("docker", "fixture")

    def test_fixture_rejects_root_capabilities_and_privilege_escalation(self):
        """Require process-level evidence that the fixture cannot escalate privileges."""
        for uid, bound, nnp in (("0", "0", "1"), ("70", "1", "1"), ("70", "0", "0")):
            with (
                self.subTest(uid=uid, bound=bound, nnp=nnp),
                patch.object(integration, "command") as result,
                self.assertRaisesRegex(RuntimeError, "privilege controls"),
            ):
                result.return_value.stdout = f"Uid:\t{uid}\nCapEff:\t0\nCapBnd:\t{bound}\nNoNewPrivs:\t{nnp}\n"
                integration.fixture_process("docker", "fixture")

    def test_requires_available_runtime(self):
        """Explain why integration verification cannot run without a container engine."""
        with patch.dict(integration.os.environ, {}, clear=True), patch.object(integration.shutil, "which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "Podman or Docker"):
                integration.integration([])

    def test_readiness_failure_is_bounded(self):
        """Fail with a diagnostic when the fixture never becomes ready."""
        with (
            patch.object(integration.time, "monotonic", side_effect=[0, 1, 31]),
            patch.object(integration.time, "sleep"),
            patch.object(integration.subprocess, "run") as executed,
        ):
            executed.return_value.returncode = 1
            with self.assertRaisesRegex(RuntimeError, "ready"):
                integration.wait_ready("runtime", "fixture")
