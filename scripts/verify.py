import collections
import io
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import tokenize

sys.dont_write_bytecode = True
from integration import integration

ROOTS = ("cmd", "internal", "scripts")
COGNITIVE = "github.com/uudashr/gocognit/cmd/gocognit@v1.3.0"
SUPPRESSIONS = (
    re.compile(r"\bNOSONAR\b|#\s*(?:nosec|noqa|nosemgrep)\b", re.IGNORECASE),
    re.compile(r"#\s*(?:(?:type|pyright):\s*ignore|pylint:\s*disable|ruff:\s*noqa)\b", re.IGNORECASE),
)


def require(argv):
    """Run a verification command and stop if it fails."""
    subprocess.run(argv, check=True)


def coverage(path):
    """Require statement coverage above 90 percent overall and in every measured Go package."""
    counts = collections.defaultdict(lambda: [0, 0])
    for row in path.read_text().splitlines()[1:]:
        data, statements, hits = row.split()
        group = data.rsplit("/", 1)[0]
        total = int(statements)
        for key in (group, "aggregate"):
            counts[key][0] += total if int(hits) else 0
            counts[key][1] += total
    if not counts:
        raise RuntimeError("No coverage measurements")
    for package, (hit, total) in sorted(counts.items()):
        print(f"{package}: {hit}/{total} ({hit / total:.2%})")
    if any(10 * hit <= 9 * total for hit, total in counts.values()):
        raise RuntimeError("Coverage must exceed 90% in every package and in aggregate")


def suppressions():
    """Check directives in comment tokens while leaving prose and string literals alone."""
    require(["go", "run", "./scripts/sourcecheck"])
    for directory in ("examples", "scripts"):
        for path in pathlib.Path(directory).rglob("*.py"):
            tokens = tokenize.tokenize(io.BytesIO(path.read_bytes()).readline)
            for token in tokens:
                if token.type == tokenize.COMMENT and any(pattern.search(token.string) for pattern in SUPPRESSIONS):
                    raise RuntimeError(f"Comment-based analyzer suppression in {path}:{token.start[0]}")


def complexity():
    """Enforce the per-function cognitive complexity limit on the authored Go tree."""
    require(["go", "run", COGNITIVE, "-exact-recursion", "-over", "15", *ROOTS])


def cpd(files, output):
    """Measure Go line duplication and compare each measured group with the threshold."""
    require([
        "npx", "--yes", "jscpd@5.4.3", "--format", "go", "--min-lines", "10",
        "--min-tokens", "100", "--reporters", "json", "--output", str(output), *files,
    ])
    report = json.loads((output / "jscpd-report.json").read_text())
    for entry in source_groups(report):
        name, duplicated, total = entry
        print(f"{name}: {duplicated}/{total} duplicate lines")
        if total > 0 and duplicated * 100 >= total:
            raise RuntimeError(f"Duplication must be below 1% in {name}")


def source_groups(report):
    """Yield aggregate and per-package duplication counts without counting overlapping clones twice."""
    total = report["statistics"]["total"]
    yield "aggregate", total["duplicatedLines"], total["lines"]
    files = [path for root in ROOTS for path in pathlib.Path(root).rglob("*.go")]
    duplicates = collections.defaultdict(set)
    for clone in report["duplicates"]:
        for side in ("firstFile", "secondFile"):
            item = clone[side]
            path = next(p for p in files if p.as_posix().endswith(item["name"]))
            duplicates[path].update(range(item["start"], item["end"] + 1))
    packages = collections.defaultdict(lambda: [0, 0])
    for path in files:
        packages[path.parent][0] += len(duplicates[path])
        packages[path.parent][1] += len(path.read_text().splitlines())
    for package, (duplicate, total) in sorted(packages.items()):
        yield package, duplicate, total


def verify(profile, output):
    """Run formatting, vet, source policy, integration, coverage, and duplication checks."""
    files = [str(file) for root in ROOTS for file in pathlib.Path(root).rglob("*.go")]
    format_check = subprocess.run(["gofmt", "-l", *files], capture_output=True, text=True, check=True)
    if format_check.stdout:
        raise RuntimeError("Go files require gofmt:\n" + format_check.stdout)
    require(["go", "vet", "./..."])
    suppressions()
    complexity()
    if integration(["-race", "-coverprofile=" + str(profile)]) != 0:
        raise RuntimeError("Integration or race verification failed")
    coverage(profile)
    cpd([str(path) for path in map(pathlib.Path, ROOTS)], output)


if __name__ == "__main__":
    if len(sys.argv) > 2:
        raise SystemExit("usage: python3 scripts/verify.py [evidence-directory]")
    destination = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else pathlib.Path(tempfile.mkdtemp(prefix="haltwitness-verification-"))
    destination.mkdir(parents=True, exist_ok=True)
    verify(destination / "coverage.out", destination / "duplication")
    print(f"Verification evidence: {destination}")
