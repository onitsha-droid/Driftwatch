//! Stellar/Soroban SDK version matrix.
//!
//! This is the authoritative in-binary database of:
//!   - Which crate versions are current, deprecated, or unsupported
//!   - Which soroban-sdk major maps to which stellar-cli major
//!   - Which protocol version each SDK major targets
//!
//! ## Update policy (from SDF)
//!
//! "The two most recent soroban-sdk major releases are supported with
//!  critical security fixes. General bugs are only fixed on the latest
//!  major release."
//!
//! Source: https://github.com/stellar/rs-soroban-sdk
//!
//! ## Version matrix (as of December 2026)
//!
//! | soroban-sdk | stellar-cli | Protocol | Status      |
//! |-------------|-------------|----------|-------------|
//! | 30.x        | 30.x        | 30 Bell  | ✅ Current  |
//! | 22.x        | 22.x        | 22 Lyra  | ⚠ Supported |
//! | 21.x and below | —        | —        | ❌ EOL      |

use semver::Version;

/// Support status of a crate version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupportStatus {
    /// Latest major — receives bug fixes and new features.
    Current,
    /// Previous major — receives critical security fixes only.
    SecurityOnly,
    /// No longer supported; upgrade required.
    EndOfLife,
}

impl SupportStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::SecurityOnly => "security-only",
            Self::EndOfLife => "end-of-life",
        }
    }

    pub fn is_safe(&self) -> bool {
        matches!(self, Self::Current | Self::SecurityOnly)
    }
}

/// Describes one major version of a Stellar SDK crate.
#[derive(Debug, Clone)]
pub struct SdkMajorVersion {
    /// The crate name on crates.io.
    pub crate_name: &'static str,
    /// Major version number.
    pub major: u64,
    /// Minimum patch that is free of known CVEs within this major.
    /// None means no known CVEs within this major.
    pub min_safe_patch: Option<&'static str>,
    /// Support status.
    pub status: SupportStatus,
    /// Stellar protocol version this major targets.
    pub protocol: u32,
    /// The stellar-cli major that must be used with this soroban-sdk major.
    /// None for crates that do not pair with stellar-cli.
    pub paired_cli_major: Option<u64>,
    /// Link to official release notes.
    pub release_url: &'static str,
}

/// Full version matrix for all tracked Stellar crates.
pub const SDK_MATRIX: &[SdkMajorVersion] = &[
    // ── soroban-sdk ──────────────────────────────────────────────────────────
    SdkMajorVersion {
        crate_name: "soroban-sdk",
        major: 30,
        min_safe_patch: None, // no known CVEs in v30.x as of Dec 2026
        status: SupportStatus::Current,
        protocol: 30,
        paired_cli_major: Some(30),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-sdk",
        major: 25,
        // CVE-2026-32322 is fixed in 25.3.0+
        min_safe_patch: Some("25.3.0"),
        status: SupportStatus::SecurityOnly,
        protocol: 25,
        paired_cli_major: Some(25),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-sdk",
        major: 23,
        // CVE-2026-32322 is fixed in 23.5.3+
        min_safe_patch: Some("23.5.3"),
        status: SupportStatus::EndOfLife,
        protocol: 23,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-sdk",
        major: 22,
        // CVE-2026-32322 is fixed in 22.0.11+
        // Source: https://github.com/stellar/rs-soroban-sdk/security/advisories/GHSA-96xm-fv9w-pf3f
        min_safe_patch: Some("22.0.11"),
        status: SupportStatus::SecurityOnly,
        protocol: 22,
        paired_cli_major: Some(22),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-sdk",
        major: 21,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 21,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-sdk",
        major: 20,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 20,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    // ── stellar-sdk (TypeScript) — not in Cargo.toml but checked via package.json
    // Noted here for documentation; actual TypeScript scanning happens separately.

    // ── soroban-spec ─────────────────────────────────────────────────────────
    SdkMajorVersion {
        crate_name: "soroban-spec",
        major: 22,
        min_safe_patch: None,
        status: SupportStatus::Current,
        protocol: 22,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
];

/// All crate names Driftwatch tracks in Cargo.toml files.
pub const TRACKED_CRATES: &[&str] = &[
    "soroban-sdk",
    "soroban-spec",
    "soroban-token-sdk",
    "stellar-sdk",
    "stellar-xdr",
    "soroban-client",
];

/// Look up all version records for a given crate name.
pub fn versions_for(crate_name: &str) -> Vec<&'static SdkMajorVersion> {
    SDK_MATRIX
        .iter()
        .filter(|v| v.crate_name == crate_name)
        .collect()
}

/// Return the status for a specific version string of a tracked crate.
/// Returns None if the crate is not in the matrix at all.
pub fn status_for_version(
    crate_name: &str,
    version_str: &str,
) -> Option<(&'static SdkMajorVersion, VersionIssue)> {
    let parsed = crate::db::parse_cargo_version(version_str)?;

    let candidates = versions_for(crate_name);
    if candidates.is_empty() {
        return None;
    }

    // Find the matrix entry matching this major, or fall back to the lowest EOL major
    // if the crate is older than all tracked majors.
    let entry = match candidates.iter().copied().find(|v| v.major == parsed.major) {
        Some(entry) => entry,
        None => {
            let lowest = candidates.into_iter().min_by_key(|v| v.major)?;
            if parsed.major < lowest.major && lowest.status == SupportStatus::EndOfLife {
                return Some((lowest, VersionIssue::EndOfLife));
            }
            return None;
        }
    };

    let issue = match &entry.status {
        SupportStatus::EndOfLife => {
            if let Some(min_safe) = entry.min_safe_patch {
                let min = Version::parse(min_safe).expect("valid semver in DB");
                if parsed < min {
                    VersionIssue::KnownVulnerable { min_safe }
                } else {
                    VersionIssue::EndOfLife
                }
            } else {
                VersionIssue::EndOfLife
            }
        }
        SupportStatus::SecurityOnly => {
            if let Some(min_safe) = entry.min_safe_patch {
                let min = Version::parse(min_safe).expect("valid semver in DB");
                if parsed < min {
                    VersionIssue::KnownVulnerable { min_safe }
                } else {
                    VersionIssue::SecurityOnly
                }
            } else {
                VersionIssue::SecurityOnly
            }
        }
        SupportStatus::Current => {
            if let Some(min_safe) = entry.min_safe_patch {
                let min = Version::parse(min_safe).expect("valid semver in DB");
                if parsed < min {
                    VersionIssue::KnownVulnerable { min_safe }
                } else {
                    VersionIssue::None
                }
            } else {
                VersionIssue::None
            }
        }
    };

    Some((entry, issue))
}

/// The specific problem found with a version, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionIssue {
    /// No known issue.
    None,
    /// On the security-only support track; should plan to upgrade.
    SecurityOnly,
    /// Explicitly end-of-life; no fixes of any kind.
    EndOfLife,
    /// A known CVE affects this exact version; must upgrade to min_safe.
    KnownVulnerable { min_safe: &'static str },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cve_26_32322_detected_on_22_0_10() {
        let (entry, issue) = status_for_version("soroban-sdk", "22.0.10").unwrap();
        assert_eq!(entry.major, 22);
        assert!(matches!(
            issue,
            VersionIssue::KnownVulnerable {
                min_safe: "22.0.11"
            }
        ));
    }

    #[test]
    fn test_22_0_11_is_safe_but_security_only() {
        let (entry, issue) = status_for_version("soroban-sdk", "22.0.11").unwrap();
        assert_eq!(entry.major, 22);
        assert_eq!(issue, VersionIssue::SecurityOnly);
    }

    #[test]
    fn test_v30_is_current_and_clean() {
        let (entry, issue) = status_for_version("soroban-sdk", "30.0.0").unwrap();
        assert_eq!(entry.major, 30);
        assert_eq!(entry.status, SupportStatus::Current);
        assert_eq!(issue, VersionIssue::None);
    }

    #[test]
    fn test_v20_is_eol() {
        let (_, issue) = status_for_version("soroban-sdk", "20.5.1").unwrap();
        assert_eq!(issue, VersionIssue::EndOfLife);
    }

    #[test]
    fn test_untracked_crate_returns_none() {
        assert!(status_for_version("some-random-crate", "1.0.0").is_none());
    }

    #[test]
    fn test_caret_prefix_stripped() {
        // Cargo.toml often has soroban-sdk = "^22.0.5"
        let result = status_for_version("soroban-sdk", "^22.0.5");
        assert!(result.is_some());
    }

    #[test]
    fn test_all_matrix_entries_have_valid_semver_patches() {
        for entry in SDK_MATRIX {
            if let Some(patch) = entry.min_safe_patch {
                Version::parse(patch).unwrap_or_else(|e| {
                    panic!(
                        "Invalid semver {} in matrix entry {}: {}",
                        patch, entry.crate_name, e
                    )
                });
            }
        }
    }

    #[test]
    fn test_cargo_semver_shorthands_and_operators() {
        for spec in ["22", "22.0", "~22.0.5", "=22.0.5"] {
            let (_, issue) = status_for_version("soroban-sdk", spec).unwrap();
            assert_eq!(
                issue,
                VersionIssue::KnownVulnerable {
                    min_safe: "22.0.11"
                },
                "expected KnownVulnerable for {spec}"
            );
        }
    }

    #[test]
    fn test_old_unlisted_major_is_eol() {
        let (_, issue) = status_for_version("soroban-sdk", "19.0.0").unwrap();
        assert_eq!(issue, VersionIssue::EndOfLife);
    }

    #[test]
    fn test_v23_and_v25_matrix_entries() {
        let (_, v23_vuln) = status_for_version("soroban-sdk", "23.5.2").unwrap();
        assert_eq!(
            v23_vuln,
            VersionIssue::KnownVulnerable { min_safe: "23.5.3" }
        );

        let (_, v23_patched_eol) = status_for_version("soroban-sdk", "23.5.3").unwrap();
        assert_eq!(v23_patched_eol, VersionIssue::EndOfLife);

        let (_, v25_vuln) = status_for_version("soroban-sdk", "25.0.0").unwrap();
        assert_eq!(
            v25_vuln,
            VersionIssue::KnownVulnerable { min_safe: "25.3.0" }
        );

        let (_, v25_safe) = status_for_version("soroban-sdk", "25.3.0").unwrap();
        assert_eq!(v25_safe, VersionIssue::SecurityOnly);
    }
}
