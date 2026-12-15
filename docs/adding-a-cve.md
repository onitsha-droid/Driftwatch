# Adding a CVE Entry

When a new vulnerability is published for a Stellar/Soroban crate:

## 1. Find the advisory

- GitHub Security Advisories: https://github.com/stellar/rs-soroban-sdk/security/advisories
- NVD: https://nvd.nist.gov/vuln/search?query=soroban
- Certora: https://www.certora.com (publishes Soroban formal verification findings)

## 2. Determine the affected range

Use the advisory's "affected versions" field. Express it as a SemVer
requirement compatible with the `semver` crate:

```
">=20.0.0, <22.0.11"   — affects v20 and v21 completely, v22 before patch
">=25.0.0, <=25.0.0"   — affects exactly v25.0.0
"<30.0.0"              — affects everything before v30
```

## 3. Add the entry to `src/db/cves.rs`

```rust
CveEntry {
    id:             "CVE-YYYY-NNNNN",
    crate_name:     "soroban-sdk",
    affected_range: ">=22.0.0, <22.0.11",
    fixed_in:       "22.0.11",
    severity:       Severity::Medium,
    description:    "One-sentence plain-English impact description.",
    advisory_url:   "https://github.com/stellar/rs-soroban-sdk/security/advisories/GHSA-...",
},
```

## 4. Add a unit test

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

## 5. Commit with source citation

```
fix(db): add CVE-YYYY-NNNNN to soroban-sdk tracking

Affected: soroban-sdk >=22.0.0 <22.0.11
Fixed in: 22.0.11
Severity: MEDIUM
Source: https://github.com/stellar/rs-soroban-sdk/security/advisories/GHSA-...
```

## 6. Update the matrix if needed

If the CVE requires raising a `min_safe_patch` in `src/db/versions.rs`,
update that entry in the same commit.
