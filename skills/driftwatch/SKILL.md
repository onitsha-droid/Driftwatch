---
name: driftwatch
description: Run Stellar/Soroban SDK drift, workspace skew, toolchain alignment, and release hygiene checks using Driftwatch.
---

# Driftwatch Skill

Use `driftwatch` before finishing any Stellar / Soroban contract or full-stack dApp task to catch ecosystem drift that `cargo check` and `cargo audit` miss.

## Workflow

1. **Diagnose the workspace**
   ```bash
   driftwatch doctor --json --no-exit-code
   ```
   - Checks `soroban-sdk`, `soroban-spec`, `soroban-token-sdk`, `stellar-xdr`, OpenZeppelin Stellar Contracts (`v0.8`), and `@stellar/stellar-sdk` / `@stellar/freighter-api` (Varial migration).
   - Inspects `Cargo.lock` for transitive duplicate `soroban-sdk` / `stellar-xdr` majors (`SOROBAN-004`).
   - Verifies `[profile.release]` (`overflow-checks = true`, `opt-level = "z"`, `lto = true`, `panic = "abort"`) and `testutils` isolation (`SOROBAN-001`..`SOROBAN-003`).
   - Verifies `stellar-cli`, GitHub Actions pins, and `rust-toolchain.toml` (`wasm32v1-none`).

2. **Apply safe automated fixes**
   ```bash
   driftwatch fix --all --dry-run
   driftwatch fix --all
   ```
   - Applies patch-level CVE bumps and adds/patches `[profile.release]` in place.
   - If `Cargo.lock` had pinned an older patch, run the printed `cargo update -p <crate>` command.

3. **MCP Integration**
   If your agent environment supports MCP stdio servers, register `driftwatch mcp` to call `driftwatch_doctor`, `driftwatch_scan`, `driftwatch_fix`, and `driftwatch_matrix` directly.
