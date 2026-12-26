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
use serde::{Deserialize, Serialize};

/// Support status of a crate version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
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
        major: 29,
        min_safe_patch: None,
        status: SupportStatus::SecurityOnly,
        protocol: 29,
        paired_cli_major: Some(29),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-sdk",
        major: 28,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 28,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-sdk",
        major: 27,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 27,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-sdk",
        major: 26,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 26,
        paired_cli_major: None,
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
        major: 30,
        min_safe_patch: None,
        status: SupportStatus::Current,
        protocol: 30,
        paired_cli_major: Some(30),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-spec",
        major: 29,
        min_safe_patch: None,
        status: SupportStatus::SecurityOnly,
        protocol: 29,
        paired_cli_major: Some(29),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-spec",
        major: 28,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 28,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-spec",
        major: 27,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 27,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-spec",
        major: 26,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 26,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-spec",
        major: 25,
        min_safe_patch: None,
        status: SupportStatus::SecurityOnly,
        protocol: 25,
        paired_cli_major: Some(25),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-spec",
        major: 23,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 23,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-spec",
        major: 22,
        min_safe_patch: None,
        status: SupportStatus::SecurityOnly,
        protocol: 22,
        paired_cli_major: Some(22),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-spec",
        major: 21,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 21,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-spec",
        major: 20,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 20,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    // ── soroban-token-sdk ────────────────────────────────────────────────────
    SdkMajorVersion {
        crate_name: "soroban-token-sdk",
        major: 30,
        min_safe_patch: None,
        status: SupportStatus::Current,
        protocol: 30,
        paired_cli_major: Some(30),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-token-sdk",
        major: 29,
        min_safe_patch: None,
        status: SupportStatus::SecurityOnly,
        protocol: 29,
        paired_cli_major: Some(29),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-token-sdk",
        major: 28,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 28,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-token-sdk",
        major: 27,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 27,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-token-sdk",
        major: 26,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 26,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-token-sdk",
        major: 25,
        min_safe_patch: None,
        status: SupportStatus::SecurityOnly,
        protocol: 25,
        paired_cli_major: Some(25),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-token-sdk",
        major: 23,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 23,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-token-sdk",
        major: 22,
        min_safe_patch: None,
        status: SupportStatus::SecurityOnly,
        protocol: 22,
        paired_cli_major: Some(22),
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-token-sdk",
        major: 21,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 21,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "soroban-token-sdk",
        major: 20,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 20,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    // ── stellar-xdr ──────────────────────────────────────────────────────────
    SdkMajorVersion {
        crate_name: "stellar-xdr",
        major: 30,
        min_safe_patch: None,
        status: SupportStatus::Current,
        protocol: 30,
        paired_cli_major: Some(30),
        release_url: "https://github.com/stellar/rs-stellar-xdr/releases",
    },
    SdkMajorVersion {
        crate_name: "stellar-xdr",
        major: 29,
        min_safe_patch: None,
        status: SupportStatus::SecurityOnly,
        protocol: 29,
        paired_cli_major: Some(29),
        release_url: "https://github.com/stellar/rs-stellar-xdr/releases",
    },
    SdkMajorVersion {
        crate_name: "stellar-xdr",
        major: 28,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 28,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-stellar-xdr/releases",
    },
    SdkMajorVersion {
        crate_name: "stellar-xdr",
        major: 27,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 27,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-stellar-xdr/releases",
    },
    SdkMajorVersion {
        crate_name: "stellar-xdr",
        major: 26,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 26,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-stellar-xdr/releases",
    },
    SdkMajorVersion {
        crate_name: "stellar-xdr",
        major: 25,
        min_safe_patch: None,
        status: SupportStatus::SecurityOnly,
        protocol: 25,
        paired_cli_major: Some(25),
        release_url: "https://github.com/stellar/rs-stellar-xdr/releases",
    },
    SdkMajorVersion {
        crate_name: "stellar-xdr",
        major: 23,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 23,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-stellar-xdr/releases",
    },
    SdkMajorVersion {
        crate_name: "stellar-xdr",
        major: 22,
        min_safe_patch: None,
        status: SupportStatus::SecurityOnly,
        protocol: 22,
        paired_cli_major: Some(22),
        release_url: "https://github.com/stellar/rs-stellar-xdr/releases",
    },
    SdkMajorVersion {
        crate_name: "stellar-xdr",
        major: 21,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 21,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-stellar-xdr/releases",
    },
    SdkMajorVersion {
        crate_name: "stellar-xdr",
        major: 20,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 20,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-stellar-xdr/releases",
    },
    // ── Legacy / superseded Rust crates ──────────────────────────────────────
    SdkMajorVersion {
        crate_name: "soroban-client",
        major: 0,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 20,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
    SdkMajorVersion {
        crate_name: "stellar-sdk",
        major: 0,
        min_safe_patch: None,
        status: SupportStatus::EndOfLife,
        protocol: 20,
        paired_cli_major: None,
        release_url: "https://github.com/stellar/rs-soroban-sdk/releases",
    },
];

/// Describes one major version of the `@stellar/stellar-sdk` JS/TS package.
#[derive(Debug, Clone)]
pub struct JsSdkMajorVersion {
    pub package_name: &'static str,
    pub major: u64,
    pub status: SupportStatus,
    pub protocol: u32,
    pub release_url: &'static str,
}

/// Version matrix for `@stellar/stellar-sdk` (npm).
pub const JS_SDK_MATRIX: &[JsSdkMajorVersion] = &[
    JsSdkMajorVersion {
        package_name: "@stellar/stellar-sdk",
        major: 14,
        status: SupportStatus::Current,
        protocol: 30,
        release_url: "https://github.com/stellar/js-stellar-sdk/releases",
    },
    JsSdkMajorVersion {
        package_name: "@stellar/stellar-sdk",
        major: 13,
        status: SupportStatus::Current,
        protocol: 25,
        release_url: "https://github.com/stellar/js-stellar-sdk/releases",
    },
    JsSdkMajorVersion {
        package_name: "@stellar/stellar-sdk",
        major: 12,
        status: SupportStatus::SecurityOnly,
        protocol: 22,
        release_url: "https://github.com/stellar/js-stellar-sdk/releases",
    },
    JsSdkMajorVersion {
        package_name: "@stellar/stellar-sdk",
        major: 11,
        status: SupportStatus::EndOfLife,
        protocol: 21,
        release_url: "https://github.com/stellar/js-stellar-sdk/releases",
    },
];

/// OpenZeppelin Stellar Contracts crates (`v0.8` current minor).
pub const OZ_STELLAR_CRATES: &[&str] = &[
    "stellar-tokens",
    "stellar-access",
    "stellar-contract-utils",
    "stellar-macros",
];

/// Current OpenZeppelin Stellar Contracts `0.<minor>` release line.
pub const OZ_CURRENT_MINOR: u64 = 8;

/// Return the Stellar protocol upgrade codename when known.
pub fn protocol_codename(protocol: u32) -> Option<&'static str> {
    match protocol {
        30 => Some("Bell"),
        28 => Some("Adapter"),
        27 => Some("Zipper"),
        26 => Some("Yardstick"),
        25 => Some("X-Ray"),
        22 => Some("Lyra"),
        _ => None,
    }
}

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

/// Look up the paired `stellar-cli` major version for a given crate and major.
pub fn paired_cli_major_for(crate_name: &str, major: u64) -> Option<u64> {
    SDK_MATRIX
        .iter()
        .find(|v| v.crate_name == crate_name && v.major == major)
        .and_then(|v| v.paired_cli_major)
}

/// Return the support status for a `@stellar/stellar-sdk` npm version requirement.
pub fn js_sdk_status(version_str: &str) -> Option<(&'static JsSdkMajorVersion, VersionIssue)> {
    let parsed = crate::db::parse_cargo_version(version_str)?;
    let entry = match JS_SDK_MATRIX.iter().find(|v| v.major == parsed.major) {
        Some(entry) => entry,
        None => {
            let lowest = JS_SDK_MATRIX.iter().min_by_key(|v| v.major)?;
            if parsed.major < lowest.major && lowest.status == SupportStatus::EndOfLife {
                return Some((lowest, VersionIssue::EndOfLife));
            }
            return None;
        }
    };

    let issue = match entry.status {
        SupportStatus::Current => VersionIssue::None,
        SupportStatus::SecurityOnly => VersionIssue::SecurityOnly,
        SupportStatus::EndOfLife => VersionIssue::EndOfLife,
    };
    Some((entry, issue))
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

    #[test]
    fn test_all_tracked_rust_crates_have_matrix_entries() {
        for crate_name in TRACKED_CRATES {
            assert!(
                !versions_for(crate_name).is_empty(),
                "tracked crate {crate_name} must have at least one matrix entry"
            );
        }
        assert_eq!(
            status_for_version("soroban-spec", "30.0.0").unwrap().1,
            VersionIssue::None
        );
        assert_eq!(
            status_for_version("soroban-token-sdk", "22.0.0").unwrap().1,
            VersionIssue::SecurityOnly
        );
        assert_eq!(
            status_for_version("stellar-xdr", "20.0.0").unwrap().1,
            VersionIssue::EndOfLife
        );
        assert_eq!(
            status_for_version("soroban-client", "0.2.0").unwrap().1,
            VersionIssue::EndOfLife
        );
        assert_eq!(
            status_for_version("stellar-sdk", "0.1.0").unwrap().1,
            VersionIssue::EndOfLife
        );
    }

    #[test]
    fn test_js_sdk_matrix_and_cli_pairing() {
        assert_eq!(paired_cli_major_for("soroban-sdk", 30), Some(30));
        assert_eq!(paired_cli_major_for("soroban-sdk", 22), Some(22));
        assert_eq!(paired_cli_major_for("soroban-sdk", 21), None);

        let (entry_14, issue_14) = js_sdk_status("^14.0.0").unwrap();
        assert_eq!(entry_14.major, 14);
        assert_eq!(issue_14, VersionIssue::None);

        let (_, issue_12) = js_sdk_status("~12.3.0").unwrap();
        assert_eq!(issue_12, VersionIssue::SecurityOnly);

        let (_, issue_10) = js_sdk_status("10.1.0").unwrap();
        assert_eq!(issue_10, VersionIssue::EndOfLife);
    }

    #[test]
    fn test_protocol_codenames_and_2026_lineage() {
        assert_eq!(protocol_codename(30), Some("Bell"));
        assert_eq!(protocol_codename(28), Some("Adapter"));
        assert_eq!(protocol_codename(27), Some("Zipper"));
        assert_eq!(protocol_codename(26), Some("Yardstick"));
        assert_eq!(protocol_codename(25), Some("X-Ray"));
        assert_eq!(protocol_codename(22), Some("Lyra"));
        assert_eq!(protocol_codename(29), None);

        assert_eq!(
            status_for_version("soroban-sdk", "29.0.0").unwrap().1,
            VersionIssue::SecurityOnly
        );
        for major in [26, 27, 28] {
            assert_eq!(
                status_for_version("soroban-sdk", &format!("{major}.0.0"))
                    .unwrap()
                    .1,
                VersionIssue::EndOfLife
            );
        }
    }
}
