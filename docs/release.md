# Prepare a release

Start from an approved committed revision. Run the [verification suite](verification.md), regenerate coverage, and verify the completed SonarQube analysis for that revision against PublicProjects. Confirm hosted checks complete for that same revision. Run product vulnerability and secret scans before preparing release assets.

Build with the pinned Go toolchain using `CGO_ENABLED=0`, `-trimpath`, and `-buildvcs=false`. Set `main.version` and `main.revision` at link time. Use `haltwitness-VERSION-GOOS-GOARCH.tar.gz` for the archive and the same name without the extension as its top directory. Include the executable, `version.json`, the Apache license, third-party notices and upstream license files, installation guidance, and executable examples. Use `haltwitness.exe` for Windows.

Record the exact source identity. Sort archive entries and normalize file modes, timestamps, owners, and gzip metadata. Rebuild independently from the same source and toolchain and compare the resulting archive checksums. Generate a CycloneDX SBOM from each packaged executable and include archives and SBOMs in `SHA256SUMS`.

Extract the archive into a clean consumer directory. Check `haltwitness version`, run the documented quick start, and verify reports and exit statuses. Record the platform and execution results, with native runs and cross-builds listed separately. Publish through GitHub Releases after maintainer approval and completed release verification.

The native verification matrix builds from the committed Git tree on each target platform. It verifies the archive checksum, extracts the executable, checks the version, renders an offline HTML report, and confirms delayed stopping in an authorized loopback HTTP audit. Each successful job logs the archive SHA-256. Before signing or publishing, compare every proposed archive with the digest from the successful native job for the same commit and platform.
