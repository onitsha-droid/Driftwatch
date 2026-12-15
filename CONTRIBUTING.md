# Contributing to Driftwatch

## Workflow

1. Fork; branch from `main`.
2. Run `cargo test` before opening a PR — all tests must pass.
3. Use Conventional Commits: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`.
4. PRs that touch `src/db/versions.rs` (the version matrix) must cite the
   source (Stellar docs, GitHub release, CVE advisory) in the commit body.

## Code style

`cargo fmt` and `cargo clippy -- -D warnings` before committing. Zero warnings policy.

## Adding a new CVE entry

Edit `src/db/cves.rs`. Each entry needs:
- CVE ID and severity (use the official NVD/GitHub Advisory score)
- Affected version range (SemVer constraints, tested against `semver` crate)
- Fixed-in version
- Short description (one sentence, no jargon)
- Link to the advisory

## Adding a new SDK/CLI to the matrix

Edit `src/db/versions.rs`. Each SDK entry needs:
- Crate name
- Supported major versions (the two most recent get security fixes per SDF policy)
- Current latest version
- Protocol version it targets
- Link to official release page
