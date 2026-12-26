# Contributing to Driftwatch

## Workflow

1. Fork and branch from `main`.
2. Run the full verification suite before opening a PR:
   ```bash
   cargo fmt --all -- --check
   cargo test
   cargo clippy --all-targets -- -D warnings
   ```
3. Use Conventional Commits (`feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`, `style`).
4. PRs that touch `src/db/versions.rs` (the version matrix) or `src/db/cves.rs`
   must cite the official source (Stellar docs, GitHub release, or CVE advisory)
   in the commit body.

## Code style

- Zero warnings policy (`cargo clippy --all-targets -- -D warnings` must pass).
- Formatted with `cargo fmt --all`.
- Keep zero unnecessary external dependencies.

## Adding a new CVE entry

See [docs/adding-a-cve.md](docs/adding-a-cve.md) for the exact `CveEntry`
struct format, unit tests, and `--db` overlay testing instructions.

## Adding a new SDK/CLI to the matrix

Edit `src/db/versions.rs`. Each Rust SDK entry needs:
- Crate name (`soroban-sdk`, `soroban-spec`, `soroban-token-sdk`, `stellar-xdr`, etc.)
- Supported major versions (the two most recent get security fixes per SDF policy)
- Current/security-only/EOL status
- Protocol version it targets (and codename in `protocol_codename` if named)
- Paired `stellar-cli` major (when applicable)
- Link to official release page

## Adding a new `SOROBAN-XXX` doctor check

1. Implement the check in the appropriate module under `src/checks/` (`profile.rs`,
   `skew.rs`, `toolchain.rs`, `frontend.rs`, or a new module wired into `src/checks/mod.rs`).
2. Emit a `CheckDiagnostic` with a sequential `SOROBAN-XXX` rule ID, clear
   `message`, and actionable `remediation`.
3. Add unit tests in the check module and (if user-facing) an integration test in
   `tests/integration_test.rs`.
4. Document the rule in [docs/rules.md](docs/rules.md) and the summary table in
   [README.md](README.md).
