# Contributing

Run `gofmt` on Go changes and `go test ./...` before review. Include focused regression tests for evidence semantics and real integration coverage when changing transports or the PostgreSQL observer.

Document exported contracts and explain subtle invariants with focused source comments. Use the guides for longer explanations and preserve upstream legal notices. The source checks reject comment-based analyzer suppressions. See the [verification guide](docs/verification.md) for the full check suite and [security policy](SECURITY.md) for private vulnerability reporting.
