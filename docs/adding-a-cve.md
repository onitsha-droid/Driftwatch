# Adding a CVE Entry

When a new vulnerability is published for a Stellar/Soroban crate, you can
add it to the built-in database in `src/db/cves.rs` **and/or** ship it
immediately via an external `--db` JSON overlay without waiting for a new
binary release.

## 1. Find the advisory

- GitHub Security Advisories: https://github.com/stellar/rs-soroban-sdk/security/advisories
- NVD: https://nvd.nist.gov/vuln/search?query=soroban
- Certora: https://www.certora.com (publishes Soroban formal verification findings)

## 2. Determine the affected ranges

Use the advisory's "affected versions" field. Express each affected release
branch as a `semver`-compatible `AffectedRange`:

```
">=20.0.0, <22.0.11"   — affects v20–v22 before patch 22.0.11
">=23.0.0, <23.5.3"    — affects v23 before patch 23.5.3
">=25.0.0, <25.3.0"    — affects v25 before patch 25.3.0
```

## 3. Add the entry to `src/db/cves.rs`

```rust
CveEntry {
    id: "CVE-YYYY-NNNNN",
    crate_name: "soroban-sdk",
    affected_ranges: &[
        AffectedRange {
            range: ">=22.0.0, <22.0.11",
            fixed_in: "22.0.11",
        },
        AffectedRange {
            range: ">=25.0.0, <25.3.0",
            fixed_in: "25.3.0",
        },
    ],
    fixed_in: "22.0.11",
    severity: Severity::Medium,
    description: "One-sentence plain-English impact description.",
    advisory_url: "https://github.com/stellar/rs-soroban-sdk/security/advisories/GHSA-...",
},
```

## 4. Add unit tests

```rust
#[test]
fn test_cve_yyyy_nnnnn_matches_affected_version() {
    let matches = cves_for("soroban-sdk", "22.0.5");
    assert!(matches.iter().any(|c| c.id == "CVE-YYYY-NNNNN"));
}

#[test]
fn test_cve_yyyy_nnnnn_does_not_match_fixed_version() {
    let matches = cves_for("soroban-sdk", "22.0.11");
    assert!(matches.iter().all(|c| c.id != "CVE-YYYY-NNNNN"));
}
```

## 5. Update the matrix if needed

If the CVE raises a `min_safe_patch` in `src/db/versions.rs`, update that
entry in the same commit.

## 6. Test immediately with an external JSON overlay (optional)

Before opening a PR or releasing a new binary, teams can test and roll out
new advisories immediately using `--db` or `DRIFTWATCH_DB`:

```bash
driftwatch db export > driftwatch-db.json
# Add the new CVE object to the "cves" array in driftwatch-db.json
driftwatch doctor --db driftwatch-db.json
```

## 7. Commit with source citation

```
fix(db): add CVE-YYYY-NNNNN to soroban-sdk tracking

Affected: soroban-sdk >=22.0.0 <22.0.11
Fixed in: 22.0.11
Severity: MEDIUM
Source: https://github.com/stellar/rs-soroban-sdk/security/advisories/GHSA-...
```
