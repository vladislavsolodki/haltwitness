# HaltWitness

**Verify that cancelled requests actually stop their downstream work.**

A client can time out, a handler can return an error, and a trace span can end while an associated database query keeps running or a connection stays checked out. Late retries and incorrectly forwarded deadlines can waste capacity and undermine request isolation.

HaltWitness is a standalone Go CLI for investigating cancellation and resource lifecycles. Define the expected behavior, supply lifecycle evidence or run a controlled audit, then inspect which operations propagated cancellation, stopped, or released resources within the required bounds.

## What you can verify

| Scenario | Evidence HaltWitness evaluates |
| --- | --- |
| An HTTP request is cancelled while a worker keeps running | Cancellation receipt, continued activity, and operation stop |
| A unary gRPC deadline expires while a PostgreSQL query is active | Deadline and cancellation events, plus independently correlated database activity |
| A request stops but its pool lease remains held | Separate acquisition, activity, and release observations |
| A retry starts after cancellation | Retry timing and the completeness of retry observations |
| One of two overlapping requests is cancelled | Attempt-specific evidence and observation windows |
| Work is deliberately detached or allowed time for cleanup | Explicit scope and lifecycle requirements |
| A new build may have regressed | Comparison of compatible audits, including timing bounds and incomplete attempts |

## Install

GitHub Releases is the distribution channel. Once the [1.0.0 release](https://github.com/vladislavsolodki/haltwitness/releases) is available, download the archive for your platform and its accompanying `SHA256SUMS`. For Linux amd64, run the following in the download directory and continue the quick start from the extracted directory.

```sh
grep -F '  haltwitness-1.0.0-linux-amd64.tar.gz' SHA256SUMS | sha256sum -c -
tar -xzf haltwitness-1.0.0-linux-amd64.tar.gz
cd haltwitness-1.0.0-linux-amd64
mkdir -p bin
install -m 755 haltwitness bin/haltwitness
export PATH="$PWD/bin:$PATH"
haltwitness version
```

| Platform | Archive | Prior native archive checks |
| --- | --- | --- |
| Linux amd64 | `haltwitness-1.0.0-linux-amd64.tar.gz` | Passed |
| Linux arm64 | `haltwitness-1.0.0-linux-arm64.tar.gz` | Passed |
| macOS arm64 | `haltwitness-1.0.0-darwin-arm64.tar.gz` | Passed |
| Windows amd64 | `haltwitness-1.0.0-windows-amd64.tar.gz` | Passed |

The native checks passed on all four platforms in a prior run. Publication requires fresh native and archive reproduction checks on the final release revision. On Windows the executable is `haltwitness.exe`. To build from a source checkout with Go 1.27.4, run `go build -o bin/haltwitness ./cmd/haltwitness`, put `bin` on your PATH, and run `haltwitness version` from the repository root.

## Quick start

### Analyze evidence offline

The supplied example records an operation that stops within its 100 ms limit. The terminal result shows a `VERIFIED` termination finding.

```sh
haltwitness analyze examples/verified.json --policy examples/termination-policy.yml
```

Compatible inputs include OTLP trace export requests in JSON or Protobuf, normalized JSON, and compact lifecycle JSON. Offline analysis requires the executable and the input files.

### Audit a local HTTP service

Use Python 3 and two available loopback ports. From the extracted archive or source root, start the fixture in one terminal.

```sh
python3 examples/http_service.py
```

From the same directory in another terminal, with the CLI on your PATH and no existing `haltwitness.yml` or `haltwitness-trusted.yml`, generate and validate the experiment. Review the generated authorization before using it. It allows one GET to the local fixture and binds the evidence receiver to loopback.

```sh
haltwitness init --url http://127.0.0.1:18080/work --receiver 127.0.0.1:14318
haltwitness validate haltwitness.yml
haltwitness audit haltwitness.yml --authorization haltwitness-trusted.yml --format json > result.json
haltwitness report result.json --format html > result.html
```

Open `result.html` and inspect the operation's termination status and timing. Restart the fixture with `python3 examples/http_service.py --variant continue` to see a confirmed termination violation from the same audit command.

### Verify in CI

After authorizing the experiment and configuring the evidence source, run one command. It writes JUnit XML and returns an exit status you can use directly as a CI step.

```sh
haltwitness audit haltwitness.yml --authorization haltwitness-trusted.yml --format junit > audit.xml
```

| Exit | Verification result |
| --- | --- |
| 0 | All required checks verified |
| 1 | At least one confirmed violation |
| 2 | Required verification incomplete, including suspected violations |
| 3 | Invalid input or execution error |

Terminal, JSON, Markdown, HTML, and JUnit XML reports are generated locally. Reformatting a report has its own execution status. Use the original `audit` or `analyze` exit status to enforce verification.

## Connect your application

Define limits for propagation, termination, release, or all three. Existing OpenTelemetry spans can establish operation identity and ancestry. Map application events to lifecycle observations using a shared policy, or emit canonical events or compact JSON when instrumentation lacks the required facts. A span end alone cannot verify termination. Sampling, gaps, uncertain clocks, or evidence that arrives beyond the observation window can leave checks inconclusive. Confirmed violations need sufficient evidence, and suspected violations remain incomplete for CI. [Evidence, policy, and timing](docs/evidence.md)

For PostgreSQL, a read-only observer samples activity for an attempt-correlated query. An observed active query can prove continued work. A disappearance can reflect a visibility or identity change, and an idle backend cannot prove pool release. Record application cancellation receipt, actual operation stop, and pool release at their respective boundaries. [HTTP, unary gRPC, and PostgreSQL setup](docs/usage.md)

HaltWitness specializes in cancellation and resource verification alongside existing tracing systems and application tests. A conventional integration test remains a practical choice for a simple application-specific case. Use active audits only for explicitly authorized targets. [Security policy](SECURITY.md)

## Validation

| Frozen replay workflow | Maintained integration lines | Expected classifications matched |
| --- | ---: | ---: |
| HaltWitness | 493 | 14/14 |
| Extended Tracetest | 707 | 14/14 |
| Conventional verification | 503 | 14/14 |

The counts include common fixture instrumentation and integration, plus workflow-specific adapters, policy, configuration, verification, and orchestration. HaltWitness used **30.27% fewer lines** than extended Tracetest and **1.99% fewer lines** than conventional verification in this fixture.

In a separate live comparison, both workflows matched four scenarios. HaltWitness replaced a 101-line application-owned verifier. Both workflows needed the same incremental endpoint and policy configuration once the verifier was in place. A separate agent-performed first audit took 55.25 seconds with a downloaded Linux amd64 archive, Python 3, two free loopback ports, and a small previously uninstrumented inventory app. The measurement included extraction, adapter authoring, integration, and the first audit. [Benchmark methodology and measurements](docs/benchmark.md)

## Project guides

[Contributing](CONTRIBUTING.md) · [Verification](docs/verification.md) · [Release preparation](docs/release.md) · [Changelog](CHANGELOG.md) · [Apache License 2.0](LICENSE)
