//! Known CVE database for Stellar/Soroban crates.
//!
//! Each entry maps a CVE ID to affected version ranges and remediation.
//! Driftwatch checks every detected crate version against this list and
//! surfaces any match as a security finding in the report.
//!
//! ## Sources
//!
//! - GitHub Security Advisories: https://github.com/stellar/rs-soroban-sdk/security/advisories
//! - NVD: https://nvd.nist.gov/vuln/search?query=soroban
//! - Certora blog: https://www.certora.com/blog/cve-2026-32322-soroban-sdk-bug

use serde::{Deserialize, Serialize};

/// Severity following CVSS v3.1 qualitative scale.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

/// A single affected version range and the corresponding minimum fixed version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AffectedRange {
    /// SemVer requirement matching affected versions in this release line.
    pub range: &'static str,
    /// First version in this release line that includes the fix.
    pub fixed_in: &'static str,
}

/// A known vulnerability entry.
#[derive(Debug, Clone)]
pub struct CveEntry {
    pub id: &'static str,
    pub crate_name: &'static str,
    /// All affected SemVer ranges and their corresponding fix versions.
    pub affected_ranges: &'static [AffectedRange],
    /// Primary / minimum version that includes the fix.
    pub fixed_in: &'static str,
    pub severity: Severity,
    /// One-sentence plain-English description of the impact.
    pub description: &'static str,
    /// Link to the official advisory.
    pub advisory_url: &'static str,
}

impl CveEntry {
    /// True if the given version string falls inside any of this CVE's affected ranges.
    pub fn affects(&self, version_str: &str) -> bool {
        let Some(v) = crate::db::parse_cargo_version(version_str) else {
            return false;
        };
        self.affected_ranges
            .iter()
            .any(|ar| crate::db::matches_version_req(ar.range, &v))
    }

    /// Return the specific `fixed_in` version for the branch matching `version_str`,
    /// falling back to the primary `fixed_in` if no range matches.
    pub fn fixed_in_for(&self, version_str: &str) -> &'static str {
        if let Some(v) = crate::db::parse_cargo_version(version_str) {
            if let Some(ar) = self
                .affected_ranges
                .iter()
                .find(|ar| crate::db::matches_version_req(ar.range, &v))
            {
                return ar.fixed_in;
            }
        }
        self.fixed_in
    }
}

/// All known CVEs tracked by Driftwatch.
pub const CVE_DATABASE: &[CveEntry] = &[CveEntry {
    id: "CVE-2026-32322",
    crate_name: "soroban-sdk",
    // Affects v20-v22 (<22.0.11), v23 (<23.5.3), and v25 (<25.3.0)
    // Fixed in: 22.0.11, 23.5.3, 25.3.0 (per GitHub/Sonatype advisory)
    affected_ranges: &[
        AffectedRange {
            range: ">=20.0.0, <22.0.11",
            fixed_in: "22.0.11",
        },
        AffectedRange {
            range: ">=23.0.0, <23.5.3",
            fixed_in: "23.5.3",
        },
        AffectedRange {
            range: ">=25.0.0, <25.3.0",
            fixed_in: "25.3.0",
        },
    ],
    fixed_in: "22.0.11",
    severity: Severity::Medium,
    description: "Arithmetic overflow in Bytes::slice, Vec::slice, and Prng::gen_range \
                         (u64) allows user-controlled range bounds to silently operate on \
                         incorrect data ranges or produce random numbers from an unintended \
                         range, potentially corrupting contract state.",
    advisory_url:
        "https://github.com/stellar/rs-soroban-sdk/security/advisories/GHSA-96xm-fv9w-pf3f",
}];

/// Return all CVEs that apply to a given crate version.
pub fn cves_for(crate_name: &str, version_str: &str) -> Vec<&'static CveEntry> {
    CVE_DATABASE
        .iter()
        .filter(|e| e.crate_name == crate_name && e.affects(version_str))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use semver::{Version, VersionReq};

    #[test]
    fn test_cve_26_32322_matches_22_0_10() {
        let matches = cves_for("soroban-sdk", "22.0.10");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].id, "CVE-2026-32322");
    }

    #[test]
    fn test_cve_26_32322_does_not_match_22_0_11() {
        let matches = cves_for("soroban-sdk", "22.0.11");
        assert!(matches.is_empty(), "22.0.11 is the fix — should not match");
    }

    #[test]
    fn test_cve_26_32322_does_not_match_v30() {
        let matches = cves_for("soroban-sdk", "30.0.0");
        assert!(matches.is_empty());
    }

    #[test]
    fn test_caret_version_is_handled() {
        let matches = cves_for("soroban-sdk", "^22.0.5");
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_unrelated_crate_no_matches() {
        let matches = cves_for("serde", "1.0.0");
        assert!(matches.is_empty());
    }

    #[test]
    fn test_all_cve_ranges_parse() {
        for entry in CVE_DATABASE {
            assert!(
                !entry.affected_ranges.is_empty(),
                "{} must have at least one affected range",
                entry.id
            );
            for ar in entry.affected_ranges {
                VersionReq::parse(ar.range).unwrap_or_else(|e| {
                    panic!("Bad affected_range '{}' in {}: {}", ar.range, entry.id, e)
                });
                Version::parse(ar.fixed_in).unwrap_or_else(|e| {
                    panic!("Bad fixed_in '{}' in {}: {}", ar.fixed_in, entry.id, e)
                });
            }
            Version::parse(entry.fixed_in)
                .unwrap_or_else(|e| panic!("Bad primary fixed_in in {}: {}", entry.id, e));
        }
    }

    #[test]
    fn test_partial_and_operator_versions_handled() {
        assert_eq!(cves_for("soroban-sdk", "22").len(), 1);
        assert_eq!(cves_for("soroban-sdk", "22.0").len(), 1);
        assert_eq!(cves_for("soroban-sdk", "~22.0.5").len(), 1);
    }

    #[test]
    fn test_cve_26_32322_v23_and_v25_ranges() {
        let v23 = cves_for("soroban-sdk", "23.5.2");
        assert_eq!(v23.len(), 1);
        assert_eq!(v23[0].fixed_in_for("23.5.2"), "23.5.3");
        assert!(cves_for("soroban-sdk", "23.5.3").is_empty());

        let v25 = cves_for("soroban-sdk", "25.0.0");
        assert_eq!(v25.len(), 1);
        assert_eq!(v25[0].fixed_in_for("25.0.0"), "25.3.0");
        assert!(cves_for("soroban-sdk", "25.3.0").is_empty());
    }
}
