# Cancellation verification benchmarks

## Frozen replay

All three workflows used the same captured HTTP, unary gRPC, and PostgreSQL attempts, with the same expected classifications and evidence boundaries. The cases covered ordinary success, corrected HTTP and gRPC cancellation, missing propagation, continued database activity, late retry, inflated deadline, delayed termination, retained pool lease, explicitly detached work, required rollback, missing evidence, ambiguous correlation, and overlapping timing uncertainty. A separate PostgreSQL connection observed the target query before cancellation and identified it again after the gRPC handler returned in the continuation case.

| Workflow | Shared lines | Workflow-specific lines | Maintained integration lines | Classifications matched |
| --- | ---: | ---: | ---: | ---: |
| HaltWitness | 460 | 33 | 493 | 14/14 |
| Extended Tracetest 1.7.1 | 460 | 247 | 707 | 14/14 |
| Conventional verification | 460 | 43 | 503 | 14/14 |

HaltWitness used **30.27% fewer maintained lines** than extended Tracetest and **1.99% fewer** than conventional verification.

Count nonblank maintained lines. Each workflow includes the shared instrumentation and fixture integration once, plus its application-specific adapters, configuration, policy, verification code, and orchestration. The HaltWitness workflow includes a 31-line projection adapter and a two-line policy. The adapter maps captured observations into lifecycle records and preserves identity, timing bounds, and explicitly trustworthy completeness. Extended Tracetest runs OTLP-backed assertions and uses supplemental code for cancellation and completeness decisions. Generic tool internals, unchanged fixture business logic, and generated outputs are outside the count.

### Reproduce the replay

Use the frozen fixture workspace with the original captured attempts, projection adapter, policy, conventional verifier, Tracetest runner, and expected classifications. These inputs are required separately from the release archive. The commands below assume `FIXTURE` points to the capture and comparator workspace and `ADAPTER` and `POLICY` point to the matching projection and policy. Set `TRACETEST_API` and `TRACETEST_OTLP` to the HTTP base URL and OTLP address of the isolated fixture server. See the [security policy](../SECURITY.md) for fixture boundaries.

```sh
python3 "$ADAPTER" < "$FIXTURE/packaged-attempts.jsonl" > lifecycle.json
haltwitness analyze lifecycle.json --policy "$POLICY" --format json > haltwitness.json
test "$?" -eq 1
python3 "$FIXTURE/workflows/conventional.py" < "$FIXTURE/packaged-attempts.jsonl" > conventional.jsonl
PYTHONPATH="$FIXTURE/workflows" python3 "$FIXTURE/tracetest/run.py" "$TRACETEST_API" "$TRACETEST_OTLP" "$FIXTURE/packaged-attempts.jsonl" > tracetest.jsonl
awk 'NF { n++ } END { print n }' "$ADAPTER" "$POLICY"
```

The HaltWitness exit status of 1 is expected because the capture includes confirmed violations. Compare each attempt's classification and evidence boundary with the frozen expectations in `workflows/expected.tsv`. The two JSONL comparators report `attempt`, `status`, and `boundary`. Match HaltWitness findings by attempt, operation, requirement, classification, and scope against the frozen findings, including the attempt with multiple findings. Reuse the same source files and counting boundaries for all workflows.

To check the packaged CLI offline without the comparative fixture, run from the extracted archive.

```sh
time haltwitness analyze examples/verified.json --policy examples/termination-policy.yml --format json > result.json
time haltwitness report result.json --format html > result.html
```

## Live comparison

The two workflows used native OpenTelemetry events from two synthetic inventory endpoints, a shared policy with 150 ms limits, and a 600 ms observation window. They verified corrected cancellation at both endpoints, verified release when enabled, and confirmed a delayed-stop defect. Both used the same application, events, authorization, intent, event mapping, and policy.

| Live task | HaltWitness | Reusable conventional test |
| --- | ---: | ---: |
| First endpoint | 0.626 s | 0.636 s |
| Second endpoint | 0.626 s | 0.635 s |
| Add release verification | 0.627 s | 0.635 s |
| Confirm delayed-stop defect | 0.627 s | 0.651 s |
| Peak client RSS | 16,352 KiB | 20,384 KiB |
| Application-owned reusable verifier | 0 lines | 101 lines |
| Additional endpoint intent and authorization | 29 lines in 2 files | 29 lines in 2 files |
| Additional requirement on shared policy | 2 mapping lines | 2 mapping lines |

The common application and exporter occupied 92 lines. The first endpoint used 29 lines of intent and authorization and an 11-line reusable policy. Archive verification and extraction took 0.079 seconds with prerequisites available. Parsing the existing conventional verifier took 0.001 seconds. The common application warmed up in approximately 0.03 seconds. The run times are single observations and include the configured observation window.

HaltWitness replaced a 101-line verifier in this fixture. Both workflows needed the same incremental declarations once the verifier was in place. These measurements cover the documented workflows and workloads. They establish neither a general performance advantage nor an estimate for a different application.

## First audit of an uninstrumented service

An agent completed a first useful audit in **55.25 seconds** with a downloaded Linux amd64 archive, Python 3, two free loopback ports, and a small previously uninstrumented inventory app. Installation took 0.08 seconds. Adapter authoring took 18.08 seconds and evidence integration took 35.98 seconds. Generating and validating the configuration and authorization took 0.007 seconds, application startup took 0.029 seconds, and the audit took 1.03 seconds. This is one agent-performed measurement with prerequisites in place.

See the [quick start](../README.md#quick-start) for a runnable HTTP fixture and the [operator guide](usage.md) for setup, shared policy, and PostgreSQL observation.
