# Security policy

## Report a vulnerability

Use the repository's [private vulnerability reporting form](https://github.com/vladislavsolodki/haltwitness/security/advisories/new) when enabled. If the form is unavailable, ask the maintainer for a private channel without disclosing vulnerability details publicly. Include the affected version, relevant configuration, expected and observed behavior, and a minimal reproduction with synthetic data. Remove credentials and sensitive telemetry.

## Active audits

Use a separately trusted authorization file and run experiments only against systems and operations you are authorized to exercise. Specify exact endpoints, HTTP or gRPC operations, allowed IP ranges, observation and concurrency limits, and request size bounds. The CLI checks destination IPs at dial time. TLS connections verify certificates. Loopback fixtures can explicitly authorize plaintext. Keep application and database credentials in the environment or a secret manager.

The evidence receiver trusts the local environment and the configured producers. An attempt ID correlates observations and provides no producer authentication. Validate the provenance of evidence and trust completeness assertions only when the producer can establish continuous, unfiltered capture and complete delivery for the relevant scope. Offline analysis runs without network access. Reports may contain application identifiers and timings, so handle them with the same care as diagnostic telemetry.

## Verification fixtures

PostgreSQL and Tracetest containers are pinned by digest for isolated integration and comparative verification with disposable synthetic data. Their scope requires non-root execution, dropped capabilities, no privilege escalation, loopback-only published endpoints, and limited fixture access. Keep workspace credentials, host container sockets, and release credentials outside the containers. Fixture images are outside the product's runtime dependencies. Isolation limits exposure to upstream findings, and changes to image identity or execution conditions require reassessment.
