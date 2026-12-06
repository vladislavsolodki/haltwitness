# Verify HaltWitness

Use Go 1.27.4, Python 3, Node.js for the duplication analyzer, and Podman or Docker for integration tests. Run `go test ./...` for a fast suite. Run `python3 scripts/verify.py` for formatting, vet, source suppression checks, complexity, coverage, duplication, integration tests, and race detection. Pass an external evidence directory as the sole argument to retain the reports. The full suite starts a disposable digest-pinned PostgreSQL fixture and stops it when finished.

Generate Go and Python coverage from the same source before running SonarQube. Install Coverage.py 7.18.0 in a verification environment and set `EVIDENCE` to an external output directory.

```sh
export COVERAGE_FILE="$EVIDENCE/python.cover"
python3 -m coverage run --branch --source=scripts scripts/verify.py "$EVIDENCE"
python3 -m coverage run --append --branch --source=scripts -m unittest discover -s scripts -p 'test_*.py'
python3 -m coverage run --append --branch --source=scripts scripts/integration.py -run TestPostgresAudit
python3 -m coverage xml -o "$EVIDENCE/coverage.xml"
sonar-scanner -Dsonar.working.directory="$EVIDENCE/sonar-work" -Dsonar.go.coverage.reportPaths="$EVIDENCE/coverage.out" -Dsonar.python.coverage.reportPaths="$EVIDENCE/coverage.xml"
```

Set `SONAR_HOST_URL` to the authorized instance and provide `SONAR_TOKEN` through a secret mechanism. Verify the completed server task, exact analysis identity, and PublicProjects gate assignment. Match the analyzed source identity and coverage reports to the revision under review.

Go statement coverage must exceed 90% in aggregate and per production package. Applicable line, branch, and new-code coverage must also exceed 90%. Keep measured duplication below 1% in aggregate, per module, and on applicable new code. Cognitive complexity is limited to 15 per authored function. Resolve confirmed issues and product vulnerabilities and complete all applicable security hotspot reviews. Hosted checks use read-only repository permissions. See the [release guide](release.md) for source identity, packaging, and platform evidence.
