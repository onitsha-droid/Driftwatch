# Architecture

## Module layout

```
src/
├── main.rs                  CLI entry point (clap 4 derive): scan, doctor, fix, db, mcp, matrix, cves
├── config.rs                Per-repo .driftwatch.toml loader (exclude, ignore_rules, ignore_crates)
├── mcp.rs                   Zero-dependency JSON-RPC 2.0 MCP stdio server (`driftwatch mcp`)
│
├── db/
│   ├── versions.rs          Rust & JS/TS SDK version matrix, 2026 protocol codenames,
│   │                        paired stellar-cli majors, and OpenZeppelin crate constants
│   ├── cves.rs              Built-in CVE database: affected semver ranges,
│   │                        fixed_in, severity, advisory URL
│   └── overlay.rs           External JSON DB export/merge overlay (--db / DRIFTWATCH_DB)
│
├── checks/
│   ├── profile.rs           SOROBAN-001..003: [profile.release] overflow-checks,
│   │                        WASM optimization flags, testutils leakage
│   ├── skew.rs              SOROBAN-004 & SOROBAN-010: workspace SDK skew, Cargo.lock
│   │                        duplicate-SDK culprit detection, OpenZeppelin v0.8 checks
│   ├── toolchain.rs         SOROBAN-005..007: stellar-cli, CI workflow, rust-toolchain.toml
│   ├── frontend.rs          SOROBAN-008..009: package.json Stellar JS/TS SDK & Varial checks
│   └── mod.rs               Doctor orchestrator (run_doctor -> DoctorReport)
│
├── scanner/
│   ├── finder.rs            WalkDir discovery for Cargo.toml, Cargo.lock, and package.json
│   │                        (skips target/, .git/, node_modules/, .cargo/, vendor/, + excludes)
│   ├── lockfile.rs          Cargo.lock parser, nearest-ancestor resolver, and reverse-dependency
│   │                        index for duplicate-major culprit detection
│   ├── toml_parser.rs       toml_edit parser: extracts tracked/ecosystem deps from
│   │                        dependencies, workspace.dependencies, target.<cfg>, and renamed pkgs
│   └── mod.rs               Scan orchestrator (applies .driftwatch.toml + --db overlay)
│
├── reporter/
│   ├── sarif.rs             SARIF 2.1.0 serializer for both `scan` and `doctor`
│   └── mod.rs               Terminal, JSON, and SARIF output + FailOn exit codes
│
└── fixer/
    └── mod.rs               Format-preserving in-place TOML patcher for SDK patch bumps,
                             [profile.release] hygiene fixes, and quiet MCP helpers
```

## Data flows

### `driftwatch scan PATH`

```
DriftwatchConfig::load_from_root(PATH)
        │
        ▼
finder::find_manifests_with_excludes(PATH, excludes)
        │
        ▼
lockfile::LockfileIndex::from_root(PATH, excludes)
        │
        ▼
toml_parser::parse_manifest(path) × N
        │
        ▼
db::versions / db::overlay::ExternalDb  ──→  scanner::Finding[]
        │
        ├─→ reporter::print_report_with_format()   text, JSON, or SARIF 2.1.0
        └─→ fixer::apply_fixes_detailed()          toml_edit in-place write + Cargo.lock hint
```

### `driftwatch doctor PATH`

```
checks::run_doctor(PATH, DoctorOptions)
  ├── scanner::scan_with_options()                 ──→ sdk_findings
  ├── checks::profile::check_workspace_profiles()  ──→ SOROBAN-001..003
  ├── checks::skew::check_workspace_skew()         ──→ SOROBAN-004, SOROBAN-010
  ├── checks::toolchain::check_toolchain_alignment() ─→ SOROBAN-005..007
  └── checks::frontend::check_frontend_sdks()      ──→ SOROBAN-008..009
        │
        ▼
  Filter via .driftwatch.toml `ignore_rules` → DoctorReport
        │
        ├─→ reporter::print_doctor_report()        text, JSON, or SARIF 2.1.0
        └─→ fixer::apply_profile_hygiene_fixes()   `driftwatch fix --hygiene` / `--all`
```

### `driftwatch mcp`

Reads JSON-RPC 2.0 requests line-by-line from `stdin` and writes responses to
`stdout` (supporting `initialize`, `ping`, `tools/list`, and `tools/call` for
`driftwatch_doctor`, `driftwatch_scan`, `driftwatch_fix`, and `driftwatch_matrix`).
Fixer calls inside MCP use quiet helpers (`apply_fixes_quiet`,
`apply_profile_hygiene_fixes_quiet`) so terminal colors never corrupt the
JSON-RPC stream.

## Key design decisions

**`toml_edit` over `toml`**
The standard `toml` crate parses into a typed value tree and re-serializes
without preserving comments or key order. `toml_edit` operates on a lossless
syntax tree, so version bumps and `[profile.release]` fixes produce minimal,
reviewable diffs.

**Offline-first built-in DB + updatable JSON overlay**
The version matrix and CVE database are compiled into the binary so `driftwatch`
works offline in airgapped CI and Docker without network calls. When teams need
to add newly published CVEs or custom lifecycle rules without recompiling,
`driftwatch db export` exports the schema (`schema_version: 1`) and
`--db <PATH>` / `DRIFTWATCH_DB=<PATH>` merges validated overrides on top of the
built-in database.

**Exit codes for CI**
Exit `1` on CVEs or `ERROR` diagnostics lets CI pipelines fail on critical
issues while optionally allowing `WARN` / `security-only` findings (exit `2`)
via `--fail-on cve` or `--fail-on eol`.

**Major-bump safety**
`soroban-sdk` major versions are tied to Stellar protocol versions and
`stellar-cli` majors. Auto-applying a major bump could silently break contract
compilation or change the target protocol, so `driftwatch fix` restricts
automatic upgrades to patch-level fixes within the same major.
