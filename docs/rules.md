# Diagnostic Rules Reference (`driftwatch doctor`)

This document describes every diagnostic rule emitted by `driftwatch doctor`.
Any rule can be suppressed per repository in `.driftwatch.toml` using
`ignore_rules = ["SOROBAN-XXX"]`.

## Summary

| Rule | Category | Severity | Fixable | Target |
|------|----------|----------|---------|--------|
| [`SOROBAN-001`](#soroban-001) | Security Hygiene | `ERROR` | Yes (`--hygiene`) | `Cargo.toml` (`[profile.release]`) |
| [`SOROBAN-002`](#soroban-002) | Security Hygiene | `WARN` | Yes (`--hygiene`) | `Cargo.toml` (`[profile.release]`) |
| [`SOROBAN-003`](#soroban-003) | Security Hygiene | `WARN` | No | `Cargo.toml` |
| [`SOROBAN-004`](#soroban-004) | Workspace Skew | `ERROR` | No | `Cargo.toml` / `Cargo.lock` |
| [`SOROBAN-005`](#soroban-005) | Toolchain Alignment | `ERROR` | No | Local `stellar` / `soroban` CLI |
| [`SOROBAN-006`](#soroban-006) | Toolchain Alignment | `WARN` | No | `.github/workflows/*.yml` |
| [`SOROBAN-007`](#soroban-007) | Toolchain Alignment | `WARN` | No | `rust-toolchain.toml` |
| [`SOROBAN-008`](#soroban-008) | Frontend SDK | `WARN` | No | `package.json` |
| [`SOROBAN-009`](#soroban-009) | Frontend SDK | `ERROR` / `WARN` | No | `package.json` |
| [`SOROBAN-010`](#soroban-010) | Workspace Skew | `ERROR` / `WARN` | No | `Cargo.toml` / `Cargo.lock` |

---

## `SOROBAN-001`

**Missing `overflow-checks = true` in `[profile.release]`**

- **Severity:** `ERROR`
- **Auto-fixable:** Yes (`driftwatch fix --hygiene`)

### Why it matters on Stellar
Rust release builds wrap integer arithmetic silently on overflow unless
`overflow-checks = true` is explicitly enabled. For Soroban smart contracts,
silent wrapping in token math, balances, or share calculations is a critical
security vulnerability.

### What triggers it
A workspace or standalone crate containing a Soroban contract (`[lib]` with
`crate-type = ["cdylib"]` and a `soroban-sdk` dependency) whose governing
`Cargo.toml` omits `[profile.release]` or sets `overflow-checks = false`.

### Remediation
Run `driftwatch fix --hygiene` or add:
```toml
[profile.release]
overflow-checks = true
```

---

## `SOROBAN-002`

**Incomplete Soroban WASM `[profile.release]` configuration**

- **Severity:** `WARN`
- **Auto-fixable:** Yes (`driftwatch fix --hygiene`)

### Why it matters on Stellar
Soroban contracts are size- and instruction-metered on-chain. Missing WASM
release settings inflate binary size, increase deployment/execution fees, and
can push complex contracts (e.g. ZK verifiers) past ledger limits.

### What triggers it
The governing `Cargo.toml` for a Soroban contract is missing one or more of:
- `opt-level = "z"` (or `"s"`)
- `lto = true` (or `"fat"` / `"thin"`)
- `panic = "abort"`
- `strip = "symbols"` (or `true`)
- `debug = 0` (or `false`)
- `codegen-units = 1`

### Remediation
Run `driftwatch fix --hygiene` to insert missing keys in place while preserving
existing comments and formatting.

---

## `SOROBAN-003`

**`soroban-sdk` `testutils` enabled outside `[dev-dependencies]`**

- **Severity:** `WARN`
- **Auto-fixable:** No

### Why it matters on Stellar
Enabling `features = ["testutils"]` in `[dependencies]` or
`[workspace.dependencies]` compiles test helpers into release builds and bloats
production WASM artefacts.

### What triggers it
A non-optional `soroban-sdk` dependency in `[dependencies]` or
`[workspace.dependencies]` includes `"testutils"` in `features`.

### Remediation
Move `testutils` to `[dev-dependencies]`:
```toml
[dependencies]
soroban-sdk = "30.0.0"

[dev-dependencies]
soroban-sdk = { version = "30.0.0", features = ["testutils"] }
```

---

## `SOROBAN-004`

**Workspace SDK skew or duplicate `soroban-sdk` / `stellar-xdr` majors in `Cargo.lock`**

- **Severity:** `ERROR`
- **Auto-fixable:** No

### Why it matters on Stellar
Mixing two major versions of `soroban-sdk` (or `stellar-xdr`) in the same
workspace or `Cargo.lock` causes cryptic `Env` / `Val` / `Address` trait-mismatch
compile errors and bloats WASM binaries. This commonly happens when `Cargo.toml`
bumps `soroban-sdk` to v30 while a transitive dependency (like an older
OpenZeppelin crate) still pins v25 or v22.

### What triggers it
1. Two manifests in the same workspace declare different `soroban-sdk` majors.
2. A companion crate (`soroban-spec`, `soroban-token-sdk`, `stellar-xdr`) has a
   different major version than the workspace's `soroban-sdk`.
3. `Cargo.lock` resolves 2+ distinct majors for `soroban-sdk` or `stellar-xdr`
   (Driftwatch names the exact culprit packages pulling each version).

### Remediation
Align all workspace members via `[workspace.dependencies]` and upgrade any
transitive crate named in the diagnostic so `Cargo.lock` resolves a single major.

---

## `SOROBAN-005`

**Installed `stellar-cli` major mismatches workspace `soroban-sdk`**

- **Severity:** `ERROR`
- **Auto-fixable:** No

### Why it matters on Stellar
`stellar-cli` and `soroban-sdk` are coupled by Stellar protocol major version.
Using a mismatched CLI can produce incompatible bindings or silent deployment
failures.

### What triggers it
When `stellar --version` (or `soroban --version`) is installed on `PATH` and
its major version differs from the workspace's paired `soroban-sdk` major.
(Skipped silently if neither binary is installed; disable with `--no-cli-check`.)

### Remediation
Install the matching CLI major:
```bash
cargo install --locked stellar-cli --version ^30.0.0
```

---

## `SOROBAN-006`

**CI workflow pins mismatched `stellar-cli` version**

- **Severity:** `WARN`
- **Auto-fixable:** No

### What triggers it
A workflow file under `.github/workflows/*.yml` or `*.yaml` pins `stellar-cli`
or `soroban-cli` (e.g. `--version 22.0.1` or `stellar-cli@22.0.1`) to a major
that differs from the workspace's `soroban-sdk` major.

### Remediation
Update the pinned CLI version in the workflow file to match your workspace SDK major.

---

## `SOROBAN-007`

**`rust-toolchain.toml` missing or outdated Soroban WASM target**

- **Severity:** `WARN`
- **Auto-fixable:** No

### What triggers it
`rust-toolchain.toml` declares `[toolchain].targets` without `wasm32v1-none` or
`wasm32-unknown-unknown`, or uses legacy `wasm32-unknown-unknown` on
`soroban-sdk` v23+.

### Remediation
Update `rust-toolchain.toml`:
```toml
[toolchain]
targets = ["wasm32v1-none"]
```

---

## `SOROBAN-008`

**Deprecated JS/TS Stellar or Freighter npm package**

- **Severity:** `WARN`
- **Auto-fixable:** No

### What triggers it
A `package.json` `dependencies` or `devDependencies` entry uses:
- `soroban-client` (deprecated)
- unscoped `stellar-sdk` (deprecated)
- `@stellar/freighter-api` (Freighter has transitioned to **Varial**)

### Remediation
- Replace `soroban-client` / `stellar-sdk` with `@stellar/stellar-sdk` v14.x.
- Migrate `@stellar/freighter-api` integrations to Varial / the updated Stellar Wallets Kit.

---

## `SOROBAN-009`

**`@stellar/stellar-sdk` on EOL or security-only major version**

- **Severity:** `ERROR` (EOL) / `WARN` (Security-Only)
- **Auto-fixable:** No

### What triggers it
`package.json` declares `@stellar/stellar-sdk` on an EOL major (`<= 11.x`) or
security-only major (`12.x`).

### Remediation
Upgrade `@stellar/stellar-sdk` to `^14.0.0` (or `^13.0.0`).

---

## `SOROBAN-010`

**OpenZeppelin Stellar Contracts EOL, outdated, or minor-version skew**

- **Severity:** `ERROR` (minor skew or `< 0.6.x`) / `WARN` (`0.6.x`–`0.7.x`)
- **Auto-fixable:** No

### Why it matters on Stellar
OpenZeppelin Stellar Contracts (`stellar-tokens`, `stellar-access`,
`stellar-contract-utils`, `stellar-macros`) are pre-1.0 crates where minor
versions track Soroban protocol upgrades and must stay aligned with each other.

### What triggers it
1. Two OpenZeppelin crates in the same workspace resolve to different `0.<minor>` versions.
2. Any OpenZeppelin crate is on `< 0.6.x` (`ERROR`) or `0.6.x`/`0.7.x` (`WARN` vs current `0.8.x`).

### Remediation
Align all OpenZeppelin Stellar Contracts crates in your workspace on `0.8.x`.
