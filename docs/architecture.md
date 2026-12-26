# Architecture

## Module layout

```
src/
├── main.rs                  CLI entry point (clap 4 derive)
│
├── db/
│   ├── versions.rs          Rust & JS/TS SDK version matrix: status, protocol
│   │                        pairing, min safe patch per major
│   ├── cves.rs              Built-in CVE database: affected semver range,
│   │                        fixed_in, severity, advisory URL
│   └── overlay.rs           External JSON DB export/merge overlay (--db / DRIFTWATCH_DB)
│
├── checks/
│   ├── profile.rs           SOROBAN-001..003: [profile.release] overflow-checks,
│   │                        WASM optimization flags, testutils leakage
│   ├── skew.rs              SOROBAN-004: workspace SDK & companion crate skew
│   ├── toolchain.rs         SOROBAN-005..007: stellar-cli, CI workflow, rust-toolchain.toml
│   ├── frontend.rs          SOROBAN-008..009: package.json Stellar JS/TS SDK checks
│   └── mod.rs               Doctor orchestrator (run_doctor -> DoctorReport)
│
├── scanner/
│   ├── finder.rs            WalkDir-based Cargo.toml & Cargo.lock discovery
│   │                        (skips target/, .git/, node_modules/, vendor/,
│   │                        plus user-supplied --exclude directories)
│   ├── lockfile.rs          Cargo.lock parser & nearest-ancestor version
│   │                        resolver for broad Cargo.toml requirements
│   ├── toml_parser.rs       toml_edit parser: extracts tracked deps from
│   │                        all dependency sections including workspace,
│   │                        target.<cfg>, and renamed packages
│   └── mod.rs               Orchestrator: finder → parser → lockfile → db
│                            lookup → Finding list sorted by severity
│
├── reporter/
│   ├── sarif.rs             SARIF 2.1.0 serialiser for GitHub Code Scanning
│   └── mod.rs               Coloured terminal output + JSON/SARIF output
│                            + policy-based exit code calculation
│
└── fixer/
    └── mod.rs               Format-preserving in-place TOML version patcher
                             (patch-level only; major bumps suggested, not applied)
```

## Data flow

```
driftwatch scan PATH
        │
        ▼
finder::find_manifests_with_excludes(PATH, excludes)
  └── walks directory, collects all Cargo.toml paths
        │
        ▼
lockfile::LockfileIndex::from_root(PATH, excludes)
  └── indexes nearest-ancestor Cargo.lock versions
        │
        ▼
toml_parser::parse_manifest(path) × N
  └── toml_edit parses file → extracts tracked dep names + versions
        │
        ▼
db::versions::status_for_version(crate, effective_version)
  └── parses Cargo SemVer requirement → matches major →
      returns (SdkMajorVersion, VersionIssue)
        │
        ▼
db::cves::cves_for(crate, effective_version)
  └── checks all CveEntry ranges → returns matching CVEs
        │
        ▼
scanner::Finding { manifest_path, crate, dep_key, section, version, resolved, issue, cves, recommended }
        │
        ├─→ reporter::print_report_with_format()   text, JSON, or SARIF 2.1.0
        └─→ fixer::apply_fixes_detailed()          toml_edit in-place write (fix subcommand)
```

## Key design decisions

**toml_edit over toml**
The standard `toml` crate parses into a typed value tree and
re-serialises without preserving comments or key order. `toml_edit`
operates on a lossless syntax tree, so a version bump produces a
one-line diff — the same as a human would write.

**Static DB, no network calls**
The version matrix and CVE database are compiled into the binary.
This means `driftwatch scan` works offline, in airgapped CI, and in
Docker without network access. The tradeoff is that the binary must
be updated to pick up newly published CVEs. The `--json` output is
designed to be consumed by an upstream orchestrator that can compare
against a live feed if desired.

**Exit codes for CI**
Exit 1 on CVE means a CI pipeline can gate on "no known vulnerabilities"
while permitting EOL/security-only warnings (exit 2) to pass with a
notification. This is the same pattern as `cargo audit`.

**Major-bump safety**
soroban-sdk major versions are not interchangeable — v22 targets
Protocol 22, v30 targets Protocol 30, and the stellar-cli major must
match. Auto-applying a major bump could silently change the deployment
target. The fixer restricts itself to patch-level changes within the
same major and prints an explicit suggestion for major bumps.
