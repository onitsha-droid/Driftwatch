# Driftwatch

**Stellar/Soroban SDK drift scanner, toolchain alignment doctor, and release hygiene fixer.**

Scan a Rust + TypeScript Stellar workspace for outdated, end-of-life, or CVE-affected Stellar SDKs, detect `stellar-cli` / `rust-toolchain.toml` / workspace SDK skew, audit Soroban `[profile.release]` security settings (`overflow-checks = true`, WASM optimization, `testutils` leakage), and apply safe fixes in place.

---

## The problem it solves

A November 2026 scan of 5,863 Stellar repos found that **22% were on a
deprecated soroban-sdk** — and nothing in their build warned them. SDK
versions on Stellar are tightly coupled to protocol versions and to the
stellar-cli major: a contract built with soroban-sdk v22 must use
stellar-cli v22, and that pairing targets Protocol 22. Building with the
wrong version fails silently until deployment.

[CVE-2026-32322](https://github.com/stellar/rs-soroban-sdk/security/advisories/GHSA-96xm-fv9w-pf3f)
— an arithmetic overflow in `Bytes::slice`, `Vec::slice`, and `Prng::gen_range`
in soroban-sdk ≤ 25.0.0 / ≤ 22.0.10 / ≤ 23.5.2 — is the live example:
it was fixed in 22.0.11 but many projects remain on the vulnerable range.

---

## Install

```bash
cargo install driftwatch
```

Or build from source:

```bash
git clone https://github.com/onitsha-droid/Driftwatch
cd Driftwatch
cargo build --release
./target/release/driftwatch --help
```

---

## Usage

### Scan a workspace

```
driftwatch scan [PATH]
```

Scans all `Cargo.toml` files under `PATH` (default: current directory),
skipping `target/`, `.git/`, `node_modules/`, and `vendor/`. When a `Cargo.lock`
is present, Driftwatch resolves broad requirements (such as `"22"` or `"^22.0"`)
against the exact locked version to avoid false positives. It also inspects
`[workspace.dependencies]`, `[target.<cfg>.dependencies]`, and renamed packages
(`package = "soroban-sdk"`).

Useful flags:
- `--format text|json|sarif` (`--json` is a shorthand for `--format json`)
- `--fail-on any|eol|cve` — control which severity causes a non-zero exit code
- `--exclude <DIR>` — skip additional directories (repeatable)
- `--no-lockfile` — evaluate raw `Cargo.toml` requirements without `Cargo.lock`

**Output example:**

```
Driftwatch — Stellar SDK Drift Scanner
────────────────────────────────────────────────────────────

⛔  Known Vulnerabilities (CVE)
────────────────────────────────────────────────────────────

  → contracts/my-contract/Cargo.toml
    crate:   soroban-sdk  v22.0.5
    issue:   KNOWN VULNERABILITY (upgrade to 22.0.11 or later)
    CVE-2026-32322  Arithmetic overflow in Bytes::slice, Vec::slice,
                    and Prng::gen_range may corrupt contract state.  [MEDIUM]
                    https://github.com/stellar/rs-soroban-sdk/security/advisories/...
                    Fixed in 22.0.11 (available on crates.io)
    fix:     upgrade to 22.0.11 → run `driftwatch fix`

Summary
────────────────────────────────────────────────────────────
  CVE      contracts/my-contract/Cargo.toml    soroban-sdk  22.0.5

  1 finding(s): 1 CVE, 0 EOL, 0 security-only
```

**Exit codes:**

| Code | Meaning |
|------|---------|
| `0` | Clean — no issues found |
| `1` | CVE found |
| `2` | EOL or security-only issues found (no active CVE) |

---

### Apply fixes

```
driftwatch fix [PATH]
```

Applies patch-level version upgrades in place for all CVE findings.
Uses [`toml_edit`](https://crates.io/crates/toml_edit) — comments,
whitespace, and key ordering are preserved. The diff is minimal and reviewable.

**Safety rules:**
- Only patch-level bumps within the same major are auto-applied.
- Major-version bumps (e.g. soroban-sdk v22 → v30) are shown as
  suggestions but never written automatically — they may require code changes.

Preview without writing:
```
driftwatch fix --dry-run
```

---

### Show the version matrix

```
driftwatch matrix
```

```
  crate                major  status     protocol           cli       min safe patch
  ──────────────────────────────────────────────────────────────────────────────────
  soroban-sdk          v30    current    proto-30 (Bell)    v30       —
  soroban-sdk          v29    sec-only   proto-29           v29       —
  soroban-sdk          v25    sec-only   proto-25 (X-Ray)   v25       25.3.0
  soroban-sdk          v22    sec-only   proto-22 (Lyra)    v22       22.0.11
  soroban-sdk          v21    eol        proto-21           —         —
  soroban-sdk          v20    eol        proto-20           —         —
```

Also prints the JS/TS `@stellar/stellar-sdk` matrix (`v11`–`v14`).

---

### Show tracked CVEs

```
driftwatch cves
```

---

### JSON output (CI)

```
driftwatch scan --json | jq '.[] | select(.issue == "known_vulnerable")'
```

Each finding in JSON:

```json
{
  "manifest": "contracts/foo/Cargo.toml",
  "crate_name": "soroban-sdk",
  "current_version": "22.0.5",
  "issue": "known_vulnerable",
  "recommended_version": "22.0.11",
  "cves": [
    {
      "id": "CVE-2026-32322",
      "severity": "MEDIUM",
      "description": "Arithmetic overflow in Bytes::slice ...",
      "fixed_in": "22.0.11",
      "advisory_url": "https://github.com/..."
    }
  ]
}
```

---

### SARIF 2.1.0 output & CI integration

GitHub Actions example with the reusable composite action:

```yaml
- uses: onitsha-droid/Driftwatch@main
  with:
    command: doctor
    fail-on: cve
    sarif-file: driftwatch.sarif

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: driftwatch.sarif
```

Or with `cargo install`:

```yaml
- name: Check Stellar SDK drift
  run: |
    cargo install driftwatch --quiet
    driftwatch scan --format sarif --no-exit-code > driftwatch.sarif
    driftwatch scan --fail-on cve   # exits 1 on CVE, 0 on EOL/security-only

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: driftwatch.sarif
```

---

## Tracked crates

Rust (`Cargo.toml` / `Cargo.lock`):
- Core / Protocol: `soroban-sdk`, `soroban-spec`, `soroban-token-sdk`, `stellar-xdr`, `soroban-client` (legacy), `stellar-sdk` (legacy)
- OpenZeppelin Stellar Contracts (`v0.8`): `stellar-tokens`, `stellar-access`, `stellar-contract-utils`, `stellar-macros`

JavaScript / TypeScript (`package.json`):
- `@stellar/stellar-sdk`, `@stellar/freighter-api` (legacy → Varial), `soroban-client` (legacy), `stellar-sdk` (legacy)

---

## Stellar Doctor (`driftwatch doctor`)

Run the full Stellar-native diagnostic suite:

```bash
driftwatch doctor [PATH]
```

Flags:
- `--format text|json|sarif` (`--json` shorthand for `--format json`)
- `--fail-on any|eol|cve`
- `--exclude <DIR>` (repeatable)
- `--no-lockfile`
- `--no-cli-check` — skip checking locally installed `stellar` / `soroban` CLI
- `--db <PATH>` — layer an external JSON database overlay (or set `DRIFTWATCH_DB`)
- `--no-exit-code`

### Diagnostic Rules

| Rule | Category | Severity | Fixable | Description |
|------|----------|----------|---------|-------------|
| `SOROBAN-001` | Security Hygiene | `ERROR` | Yes | Missing `overflow-checks = true` in `[profile.release]` |
| `SOROBAN-002` | Security Hygiene | `WARN` | Yes | Missing recommended Soroban WASM `[profile.release]` keys (`opt-level = "z"`, `lto`, `panic = "abort"`, `strip`, `debug = 0`, `codegen-units = 1`) |
| `SOROBAN-003` | Security Hygiene | `WARN` | No | `soroban-sdk` `testutils` feature enabled outside `[dev-dependencies]` |
| `SOROBAN-004` | Workspace Skew | `ERROR` | No | Mixed `soroban-sdk` majors, companion crate mismatch, or transitive duplicate `soroban-sdk`/`stellar-xdr` majors in `Cargo.lock` |
| `SOROBAN-005` | Toolchain Alignment | `ERROR` | No | Local `stellar` / `soroban` CLI major mismatches workspace `soroban-sdk` |
| `SOROBAN-006` | Toolchain Alignment | `WARN` | No | GitHub Actions workflow pins a mismatched `stellar-cli` / `soroban-cli` major |
| `SOROBAN-007` | Toolchain Alignment | `WARN` | No | `rust-toolchain.toml` missing or using legacy WASM target instead of `wasm32v1-none` |
| `SOROBAN-008` | Frontend SDK | `WARN` | No | Deprecated `soroban-client`, unscoped `stellar-sdk`, or legacy `@stellar/freighter-api` (→ Varial) npm package |
| `SOROBAN-009` | Frontend SDK | `ERROR`/`WARN` | No | `@stellar/stellar-sdk` on EOL or security-only major version |
| `SOROBAN-010` | Workspace Skew | `ERROR`/`WARN` | No | OpenZeppelin Stellar Contracts (`stellar-tokens`, `stellar-access`, `stellar-contract-utils`, `stellar-macros`) EOL, outdated vs `0.8.x`, or minor-skewed |

### Auto-fix `[profile.release]` hygiene

```bash
driftwatch fix --hygiene          # fix SOROBAN-001 / SOROBAN-002 in place
driftwatch fix --all --dry-run    # preview both SDK patch bumps and hygiene fixes
```

### External JSON Database Overlay

Export the built-in matrix & CVE database, customize or update it in CI, and pass it via `--db`:

```bash
driftwatch db export > driftwatch-db.json
driftwatch doctor --db driftwatch-db.json
```

---

### Configuration (`.driftwatch.toml`)

Place an optional `.driftwatch.toml` at your repository root to suppress specific rules, ignore crates, or exclude directories:

```toml
exclude = ["examples", "fixtures"]
ignore_rules = ["SOROBAN-007"]
ignore_crates = ["stellar-xdr"]
```

---

### AI Agent Integration (`driftwatch mcp` & `SKILL.md`)

Run Driftwatch as a Model Context Protocol (MCP) stdio server:

```bash
driftwatch mcp
```

Exposes `driftwatch_doctor`, `driftwatch_scan`, `driftwatch_fix`, and `driftwatch_matrix` over JSON-RPC 2.0 stdio. Register it in any MCP-compatible client:

```json
{
  "mcpServers": {
    "driftwatch": {
      "command": "driftwatch",
      "args": ["mcp"]
    }
  }
}
```

An agent skill is also provided at [`skills/driftwatch/SKILL.md`](skills/driftwatch/SKILL.md).

---

## Documentation

- [Diagnostic Rules Reference (`SOROBAN-001`–`SOROBAN-010`)](docs/rules.md)
- [Architecture & Data Flows](docs/architecture.md)
- [Adding a CVE Entry / `--db` Overlay Guide](docs/adding-a-cve.md)
- [Agent Skill (`SKILL.md`)](skills/driftwatch/SKILL.md)
- [Contributing Guide](CONTRIBUTING.md)

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To add a new CVE entry, edit
`src/db/cves.rs` with the advisory source cited in the commit body.
To update the version matrix, edit `src/db/versions.rs`.

## License

Apache 2.0 — see [LICENSE](LICENSE).
