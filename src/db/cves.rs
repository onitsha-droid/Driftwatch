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

use semver::{Version, VersionReq};

/// Severity following CVSS v3.1 qualitative scale.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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

/// A known vulnerability entry.
#[derive(Debug, Clone)]
pub struct CveEntry {
    pub id: &'static str,
    pub crate_name: &'static str,
    /// SemVer requirement matching all *affected* versions.
    /// Example: ">=22.0.0, <22.0.11" means any v22 before the fix.
    pub affected_range: &'static str,
    /// First version that includes the fix.
    pub fixed_in: &'static str,
    pub severity: Severity,
    /// One-sentence plain-English description of the impact.
    pub description: &'static str,
    /// Link to the official advisory.
    pub advisory_url: &'static str,
}

impl CveEntry {
    /// True if the given version string falls inside this CVE's affected range.
    pub fn affects(&self, version_str: &str) -> bool {
        let clean = version_str
            .trim_start_matches('^')
            .trim_start_matches('=')
            .trim_start_matches('~');
        let Ok(v) = Version::parse(clean) else { return false };
        let Ok(req) = VersionReq::parse(self.affected_range) else { return false };
        req.matches(&v)
    }
}

/// All known CVEs tracked by Driftwatch.
pub const CVE_DATABASE: &[CveEntry] = &[
    CveEntry {
        id:             "CVE-2026-32322",
        crate_name:     "soroban-sdk",
        // Affects every v22 release before the patch, and all v25 ≤ 25.0.0
        // Fixed in: 22.0.11, 23.5.3, 25.3.0 (per Sonatype advisory)
        affected_range: ">=20.0.0, <22.0.11",
        fixed_in:       "22.0.11",
        severity:       Severity::Medium,
        description:    "Arithmetic overflow in Bytes::slice, Vec::slice, and Prng::gen_range \
                         (u64) allows user-controlled range bounds to silently operate on \
                         incorrect data ranges or produce random numbers from an unintended \
                         range, potentially corrupting contract state.",
        advisory_url:   "https://github.com/stellar/rs-soroban-sdk/security/advisories/GHSA-96xm-fv9w-pf3f",
    },
];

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
            VersionReq::parse(entry.affected_range).unwrap_or_else(|e| {
                panic!("Bad affected_range in {}: {}", entry.id, e)
            });
            Version::parse(entry.fixed_in).unwrap_or_else(|e| {
                panic!("Bad fixed_in in {}: {}", entry.id, e)
            });
        }
    }
}
