# Prepare a release

Start from an approved committed revision. Run the [verification suite](verification.md), regenerate coverage, and verify the completed SonarQube analysis for that revision against PublicProjects. Confirm hosted checks complete for that same revision. Run product vulnerability and secret scans before preparing release assets.

Build with the pinned Go toolchain using `CGO_ENABLED=0`, `-trimpath`, and `-buildvcs=false`. Set `main.version` and `main.revision` at link time. Use `haltwitness-VERSION-GOOS-GOARCH.tar.gz` for the archive and the same name without the extension as its top directory. Include the executable, `version.json`, the Apache license, third-party notices and upstream license files, installation guidance, and executable examples. Use `haltwitness.exe` for Windows.

Record the exact source identity. Sort archive entries and normalize file modes, timestamps, owners, and gzip metadata. Rebuild independently from the same source and toolchain and compare the resulting archive checksums. Generate a CycloneDX SBOM from each packaged executable and include archives and SBOMs in `SHA256SUMS`.

Extract the archive into a clean consumer directory. Check `haltwitness version`, run the documented quick start, and verify reports and exit statuses. Record the platform and execution results, with native runs and cross-builds listed separately. Publish through GitHub Releases after maintainer approval and completed release verification.

The native verification matrix builds each archive from the committed Git tree with checkout line-ending conversion disabled. It verifies the archive checksum, extracts the executable, checks the version, renders an offline HTML report, and confirms delayed stopping in an authorized loopback HTTP audit. Each successful job retains the tested archive and its `SHA256SUMS` as a workflow artifact. The reproduction job downloads all four artifacts, checks each inner archive against its manifest, and independently rebuilds each archive for SHA-256 comparison. The integration job retains the sanitized PostgreSQL runtime record separately.

Use the successful workflow for the exact release commit. Verify every publication archive against the checksums inside its downloaded workflow artifact and review the PostgreSQL runtime record before signing. Generate SBOMs from the verified release executables.
