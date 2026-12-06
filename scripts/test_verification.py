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
    def test_strict_threshold(self):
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
        with tempfile.TemporaryDirectory() as root:
            report = {"statistics": {"total": {"lines": 100, "duplicatedLines": 1}}, "duplicates": []}
            path = pathlib.Path(root)
            (path / "jscpd-report.json").write_text(json.dumps(report))
            with patch.object(verify, "require"), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(RuntimeError):
                    verify.cpd([], path)

    def test_format_violations_stop_verification(self):
        with patch.object(verify.subprocess, "run") as executed:
            executed.return_value.stdout = "main.go\n"
            with self.assertRaisesRegex(RuntimeError, "gofmt"):
                verify.verify(None, None)

    def test_integration_failure_stops_verification(self):
        with (
            patch.object(verify.subprocess, "run") as executed,
            patch.object(verify, "comments"),
            patch.object(verify, "complexity"),
            patch.object(verify, "integration", return_value=1),
        ):
            executed.return_value.stdout = ""
            with self.assertRaisesRegex(RuntimeError, "integration|Integration"):
                verify.verify(pathlib.Path("coverage.out"), pathlib.Path("."))


class ContainerTests(unittest.TestCase):
    def test_requires_available_runtime(self):
        with patch.dict(integration.os.environ, {}, clear=True), patch.object(integration.shutil, "which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "Podman or Docker"):
                integration.integration([])

    def test_readiness_failure_is_bounded(self):
        with (
            patch.object(integration.time, "monotonic", side_effect=[0, 1, 31]),
            patch.object(integration.time, "sleep"),
            patch.object(integration.subprocess, "run") as executed,
        ):
            executed.return_value.returncode = 1
            with self.assertRaisesRegex(RuntimeError, "ready"):
                integration.wait_ready("runtime", "fixture")
