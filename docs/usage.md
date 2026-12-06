# Run HaltWitness

[Install the CLI and try the local HTTP quick start](../README.md#install). Run `haltwitness version` to see the release version and build identity.

## Configure an audit

Keep experiment intent and trusted authorization in separate strict JSON or YAML files. Use `haltwitness init` to generate both files for a loopback HTTP GET, then review the authorization and run `haltwitness validate haltwitness.yml`. Supply authorization explicitly with `--authorization` when you run the audit.

Authorize the exact endpoint and operation, allowed IP prefixes, maximum repetitions and observation window, and request size. Specify the loopback receiver in the trusted authorization. HTTPS and TLS gRPC verify certificates. Plaintext HTTP and gRPC require explicit loopback authorization. A controlled HTTP disconnect uses a dedicated plaintext loopback connection and start-triggered cancellation.

Choose `mode: cancel` for explicit client cancellation or `mode: deadline` to let a client deadline expire. For unary gRPC, use a `grpc://` or `grpcs://` authority with an explicit port and an operation of the form `/package.Service/Method`. An optional body uses Protobuf JSON. Authorize the path and SHA-256 digest of a descriptor set that includes imports and describes the unary method.

## Reuse a policy across endpoints

A shared `--policy` file carries expectations and optional OTLP event mappings. Omit inline `expectations` and `otlpEvents` when using it. Each endpoint still needs its own intent and a matching trusted authorization.

Use `within` for a common propagation, termination, and release limit. Use `propagationWithin`, `terminationWithin`, or `releaseWithin` to override an individual limit. Offline analysis accepts the same policy fields.

Concurrency defaults to one. Higher concurrency requires explicit matching authorization, must be at most eight, and cannot exceed repetitions. Attempts have separate cancellation and evidence cutoffs. Run the provided sample with two overlapping HTTP GET attempts and the fixture's native event names. Start the server in one terminal.

```sh
python3 examples/http_service.py --native-events
```

Run the audit in another terminal.

```sh
haltwitness audit examples/concurrent-audit.yml --authorization examples/concurrent-trusted.yml --policy examples/otlp-policy.yml --format html > concurrent.html
```

[Policy fields, event mapping, and completeness](evidence.md)

## Observe PostgreSQL

Authorize the observation address, allowed IP prefixes, and the name of the environment variable containing the read-only observer DSN. Use one TLS mode and verify certificates for non-loopback connections. Give the observer sufficient statistics visibility into the application role. HaltWitness reads query activity metadata from `pg_stat_activity`.

On a dedicated checked-out connection, have the application set `application_name` using the propagated attempt ID and a parameterized `set_config` call. Read the ID from the `X-HaltWitness-Attempt` HTTP header or the corresponding lowercase gRPC metadata key. Scope the attempt to one target query. Restore the setting before returning the connection, and discard the connection if restoration fails.

The observer needs a unique query identity and sufficient visibility across its samples. An idle backend cannot verify application pool release. Use separate application evidence for that requirement. [Observation guarantees](evidence.md#observation-windows-and-timing)

## Save, report, and compare

Use `audit --evidence PATH` to save a new normalized evidence file. Use `analyze --policy POLICY.yml` to evaluate compatible offline evidence.

Use `compare BASELINE.json CANDIDATE.json --format html` with compatible experiment definitions and policies. Comparisons retain incomplete attempts and include sample counts and timing envelopes. Treat imported reports as data and use `report` to render them locally. CI should use the original verification result. [Report formats and exit statuses](../README.md#verify-in-ci)
