//! Updatable external JSON database overlay for Driftwatch.
//!
//! Allows teams and CI pipelines to export the built-in matrix & CVE database
//! (`driftwatch db export`) and layer custom or newly published advisories/matrix
//! entries via `--db <path>` or `DRIFTWATCH_DB=<path>` without recompiling.

use std::path::Path;

use anyhow::{Context, Result};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::db::cves::{Severity, CVE_DATABASE};
use crate::db::versions::{SupportStatus, SDK_MATRIX};
use crate::db::{matches_version_req, parse_cargo_version};

/// Owned, JSON-serializable representation of the Driftwatch database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalDb {
    pub schema_version: u32,
    pub sdk_matrix: Vec<OwnedSdkMajorVersion>,
    pub cves: Vec<OwnedCveEntry>,
}

/// Owned equivalent of `versions::SdkMajorVersion`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnedSdkMajorVersion {
    pub crate_name: String,
    pub major: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_safe_patch: Option<String>,
    pub status: SupportStatus,
    pub protocol: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_cli_major: Option<u64>,
    pub release_url: String,
}

/// Owned equivalent of `cves::AffectedRange`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnedAffectedRange {
    pub range: String,
    pub fixed_in: String,
}

/// Owned equivalent of `cves::CveEntry`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnedCveEntry {
    pub id: String,
    pub crate_name: String,
    pub affected_ranges: Vec<OwnedAffectedRange>,
    pub fixed_in: String,
    pub severity: Severity,
    pub description: String,
    pub advisory_url: String,
}

impl OwnedCveEntry {
    /// True if `version_str` falls inside any affected range.
    pub fn affects(&self, version_str: &str) -> bool {
        let Some(v) = parse_cargo_version(version_str) else {
            return false;
        };
        self.affected_ranges
            .iter()
            .any(|ar| matches_version_req(&ar.range, &v))
    }

    /// Return the specific `fixed_in` version for the branch matching `version_str`.
    pub fn fixed_in_for(&self, version_str: &str) -> &str {
        if let Some(v) = parse_cargo_version(version_str) {
            if let Some(ar) = self
                .affected_ranges
                .iter()
                .find(|ar| matches_version_req(&ar.range, &v))
            {
                return &ar.fixed_in;
            }
        }
        &self.fixed_in
    }
}

/// Owned equivalent of `versions::VersionIssue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedVersionIssue {
    None,
    SecurityOnly,
    EndOfLife,
    KnownVulnerable { min_safe: String },
}

impl ExternalDb {
    /// Construct an `ExternalDb` from the built-in compiled-in database.
    pub fn builtin() -> Self {
        let sdk_matrix = SDK_MATRIX
            .iter()
            .map(|v| OwnedSdkMajorVersion {
                crate_name: v.crate_name.to_string(),
                major: v.major,
                min_safe_patch: v.min_safe_patch.map(ToString::to_string),
                status: v.status.clone(),
                protocol: v.protocol,
                paired_cli_major: v.paired_cli_major,
                release_url: v.release_url.to_string(),
            })
            .collect();

        let cves = CVE_DATABASE
            .iter()
            .map(|c| OwnedCveEntry {
                id: c.id.to_string(),
                crate_name: c.crate_name.to_string(),
                affected_ranges: c
                    .affected_ranges
                    .iter()
                    .map(|ar| OwnedAffectedRange {
                        range: ar.range.to_string(),
                        fixed_in: ar.fixed_in.to_string(),
                    })
                    .collect(),
                fixed_in: c.fixed_in.to_string(),
                severity: c.severity.clone(),
                description: c.description.to_string(),
                advisory_url: c.advisory_url.to_string(),
            })
            .collect();

        Self {
            schema_version: 1,
            sdk_matrix,
            cves,
        }
    }

    /// Load an overlay JSON file from `path`, validate all semver strings, and merge
    /// it over `ExternalDb::builtin()`.
    pub fn load_merged(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading database overlay {}", path.display()))?;
        let overlay: ExternalDb = serde_json::from_str(&raw)
            .with_context(|| format!("parsing JSON in {}", path.display()))?;

        if overlay.schema_version != 1 {
            anyhow::bail!(
                "unsupported database schema_version {} (expected 1)",
                overlay.schema_version
            );
        }

        for entry in &overlay.sdk_matrix {
            if let Some(ref patch) = entry.min_safe_patch {
                Version::parse(patch).with_context(|| {
                    format!(
                        "invalid min_safe_patch '{}' for {} v{}",
                        patch, entry.crate_name, entry.major
                    )
                })?;
            }
        }

        for cve in &overlay.cves {
            if cve.affected_ranges.is_empty() {
                anyhow::bail!("CVE {} must define at least one affected_range", cve.id);
            }
            Version::parse(&cve.fixed_in)
                .with_context(|| format!("invalid fixed_in '{}' in {}", cve.fixed_in, cve.id))?;
            for ar in &cve.affected_ranges {
                VersionReq::parse(&ar.range).with_context(|| {
                    format!("invalid affected_range '{}' in {}", ar.range, cve.id)
                })?;
                Version::parse(&ar.fixed_in).with_context(|| {
                    format!("invalid range fixed_in '{}' in {}", ar.fixed_in, cve.id)
                })?;
            }
        }

        let mut merged = Self::builtin();
        for entry in overlay.sdk_matrix {
            if let Some(existing) = merged
                .sdk_matrix
                .iter_mut()
                .find(|m| m.crate_name == entry.crate_name && m.major == entry.major)
            {
                *existing = entry;
            } else {
                merged.sdk_matrix.push(entry);
            }
        }

        for cve in overlay.cves {
            if let Some(existing) = merged.cves.iter_mut().find(|c| c.id == cve.id) {
                *existing = cve;
            } else {
                merged.cves.push(cve);
            }
        }

        Ok(merged)
    }

    /// Return all CVEs that apply to `crate_name` at `version_str`.
    pub fn cves_for(&self, crate_name: &str, version_str: &str) -> Vec<&OwnedCveEntry> {
        self.cves
            .iter()
            .filter(|e| e.crate_name == crate_name && e.affects(version_str))
            .collect()
    }

    /// Return the status for a specific version string of a tracked crate.
    pub fn status_for_version(
        &self,
        crate_name: &str,
        version_str: &str,
    ) -> Option<(&OwnedSdkMajorVersion, OwnedVersionIssue)> {
        let parsed = parse_cargo_version(version_str)?;
        let candidates: Vec<&OwnedSdkMajorVersion> = self
            .sdk_matrix
            .iter()
            .filter(|v| v.crate_name == crate_name)
            .collect();
        if candidates.is_empty() {
            return None;
        }

        let entry = match candidates.iter().copied().find(|v| v.major == parsed.major) {
            Some(entry) => entry,
            None => {
                let lowest = candidates.into_iter().min_by_key(|v| v.major)?;
                if parsed.major < lowest.major && lowest.status == SupportStatus::EndOfLife {
                    return Some((lowest, OwnedVersionIssue::EndOfLife));
                }
                return None;
            }
        };

        // Check both matrix min_safe_patch and any overlay CVEs for this crate/version.
        let matching_cves = self.cves_for(crate_name, version_str);
        if let Some(cve_fix) = matching_cves
            .iter()
            .filter_map(|c| {
                let fix = c.fixed_in_for(version_str);
                Version::parse(fix).ok().map(|v| (v, fix.to_string()))
            })
            .max_by(|a, b| a.0.cmp(&b.0))
        {
            return Some((
                entry,
                OwnedVersionIssue::KnownVulnerable {
                    min_safe: cve_fix.1,
                },
            ));
        }

        let issue = match &entry.status {
            SupportStatus::EndOfLife => {
                if let Some(ref min_safe) = entry.min_safe_patch {
                    if let Ok(min) = Version::parse(min_safe) {
                        if parsed < min {
                            OwnedVersionIssue::KnownVulnerable {
                                min_safe: min_safe.clone(),
                            }
                        } else {
                            OwnedVersionIssue::EndOfLife
                        }
                    } else {
                        OwnedVersionIssue::EndOfLife
                    }
                } else {
                    OwnedVersionIssue::EndOfLife
                }
            }
            SupportStatus::SecurityOnly => {
                if let Some(ref min_safe) = entry.min_safe_patch {
                    if let Ok(min) = Version::parse(min_safe) {
                        if parsed < min {
                            OwnedVersionIssue::KnownVulnerable {
                                min_safe: min_safe.clone(),
                            }
                        } else {
                            OwnedVersionIssue::SecurityOnly
                        }
                    } else {
                        OwnedVersionIssue::SecurityOnly
                    }
                } else {
                    OwnedVersionIssue::SecurityOnly
                }
            }
            SupportStatus::Current => {
                if let Some(ref min_safe) = entry.min_safe_patch {
                    if let Ok(min) = Version::parse(min_safe) {
                        if parsed < min {
                            OwnedVersionIssue::KnownVulnerable {
                                min_safe: min_safe.clone(),
                            }
                        } else {
                            OwnedVersionIssue::None
                        }
                    } else {
                        OwnedVersionIssue::None
                    }
                } else {
                    OwnedVersionIssue::None
                }
            }
        };

        Some((entry, issue))
    }

    /// Recommend the latest `Current` major version string (e.g. `"30.0.0"`) for `crate_name`.
    pub fn recommended_current_major(&self, crate_name: &str) -> Option<String> {
        self.sdk_matrix
            .iter()
            .filter(|v| v.crate_name == crate_name && v.status == SupportStatus::Current)
            .max_by_key(|v| v.major)
            .map(|v| format!("{}.0.0", v.major))
    }

    /// Look up paired `stellar-cli` major version for `crate_name` and `major`.
    pub fn paired_cli_major_for(&self, crate_name: &str, major: u64) -> Option<u64> {
        self.sdk_matrix
            .iter()
            .find(|v| v.crate_name == crate_name && v.major == major)
            .and_then(|v| v.paired_cli_major)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_builtin_round_trip_json() {
        let db = ExternalDb::builtin();
        let json = serde_json::to_string_pretty(&db).unwrap();
        let parsed: ExternalDb = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.schema_version, 1);
        assert!(!parsed.sdk_matrix.is_empty());
        assert!(!parsed.cves.is_empty());
    }

    #[test]
    fn test_overlay_merges_and_overrides() {
        let overlay = ExternalDb {
            schema_version: 1,
            sdk_matrix: vec![OwnedSdkMajorVersion {
                crate_name: "soroban-sdk".into(),
                major: 30,
                min_safe_patch: Some("30.0.2".into()),
                status: SupportStatus::Current,
                protocol: 30,
                paired_cli_major: Some(30),
                release_url: "https://example.com".into(),
            }],
            cves: vec![OwnedCveEntry {
                id: "CVE-2026-99999".into(),
                crate_name: "soroban-sdk".into(),
                affected_ranges: vec![OwnedAffectedRange {
                    range: ">=30.0.0, <30.0.2".into(),
                    fixed_in: "30.0.2".into(),
                }],
                fixed_in: "30.0.2".into(),
                severity: Severity::High,
                description: "Synthetic test advisory".into(),
                advisory_url: "https://example.com/adv".into(),
            }],
        };

        let tmp = NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), serde_json::to_string_pretty(&overlay).unwrap()).unwrap();

        let merged = ExternalDb::load_merged(tmp.path()).unwrap();
        let (_, issue) = merged.status_for_version("soroban-sdk", "30.0.1").unwrap();
        assert_eq!(
            issue,
            OwnedVersionIssue::KnownVulnerable {
                min_safe: "30.0.2".into()
            }
        );
        let cves = merged.cves_for("soroban-sdk", "30.0.1");
        assert_eq!(cves.len(), 1);
        assert_eq!(cves[0].id, "CVE-2026-99999");

        // Built-in entries remain intact
        let (_, v22_issue) = merged.status_for_version("soroban-sdk", "22.0.5").unwrap();
        assert_eq!(
            v22_issue,
            OwnedVersionIssue::KnownVulnerable {
                min_safe: "22.0.11".into()
            }
        );
    }

    #[test]
    fn test_overlay_rejects_invalid_semver() {
        let tmp = NamedTempFile::new().unwrap();
        std::fs::write(
            tmp.path(),
            r#"{"schema_version": 1, "sdk_matrix": [{"crate_name": "soroban-sdk", "major": 30, "min_safe_patch": "not-a-semver", "status": "current", "protocol": 30, "release_url": "x"}], "cves": []}"#,
        )
        .unwrap();
        assert!(ExternalDb::load_merged(tmp.path()).is_err());
    }
}
