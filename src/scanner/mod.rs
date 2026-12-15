pub mod finder;
pub mod toml_parser;

use std::path::Path;

use anyhow::Result;

use crate::db::{cves::cves_for, versions::{status_for_version, VersionIssue}};
use toml_parser::ParsedManifest;

/// A single finding from the scan — one dependency in one file.
#[derive(Debug)]
pub struct Finding {
    pub manifest_path: std::path::PathBuf,
    pub crate_name: String,
    pub current_version: String,
    pub issue: VersionIssue,
    pub cves: Vec<&'static crate::db::cves::CveEntry>,
    /// Recommended version to upgrade to, if applicable.
    pub recommended_version: Option<String>,
}

impl Finding {
    pub fn is_critical(&self) -> bool {
        matches!(self.issue, VersionIssue::KnownVulnerable { .. })
    }

    pub fn is_actionable(&self) -> bool {
        !matches!(self.issue, VersionIssue::None)
    }
}

/// Run a full scan over a directory tree.
/// Returns one Finding per (manifest, dep) pair that has an issue.
pub fn scan(root: &Path) -> Result<Vec<Finding>> {
    let manifest_paths = finder::find_manifests(root)?;
    let mut all_findings = Vec::new();

    for path in &manifest_paths {
        match toml_parser::parse_manifest(path) {
            Ok(manifest) => {
                let findings = analyse_manifest(&manifest);
                all_findings.extend(findings);
            }
            Err(e) => {
                eprintln!("⚠  Could not parse {}: {}", path.display(), e);
            }
        }
    }

    // Sort: CVEs first, then EOL, then security-only; alphabetical within
    all_findings.sort_by_key(|f| {
        let priority = match &f.issue {
            VersionIssue::KnownVulnerable { .. } => 0,
            VersionIssue::EndOfLife => 1,
            VersionIssue::SecurityOnly => 2,
            VersionIssue::None => 3,
        };
        (priority, f.crate_name.clone())
    });

    Ok(all_findings)
}

fn analyse_manifest(manifest: &ParsedManifest) -> Vec<Finding> {
    let mut findings = Vec::new();

    for dep in &manifest.deps {
        let Some((entry, issue)) = status_for_version(&dep.name, &dep.version) else {
            continue;
        };
        if matches!(issue, VersionIssue::None) {
            continue;
        }

        let cves = cves_for(&dep.name, &dep.version);
        let recommended = recommended_version(&dep.name, &issue, &entry);

        findings.push(Finding {
            manifest_path: manifest.path.clone(),
            crate_name: dep.name.clone(),
            current_version: dep.version.clone(),
            issue,
            cves,
            recommended_version: recommended,
        });
    }

    findings
}

fn recommended_version(
    crate_name: &str,
    issue: &VersionIssue,
    _entry: &crate::db::versions::SdkMajorVersion,
) -> Option<String> {
    match issue {
        VersionIssue::KnownVulnerable { min_safe } => Some(min_safe.to_string()),
        VersionIssue::EndOfLife | VersionIssue::SecurityOnly => {
            // Recommend the latest current major from the matrix
            crate::db::versions::SDK_MATRIX
                .iter()
                .filter(|v| {
                    v.crate_name == crate_name
                        && v.status == crate::db::versions::SupportStatus::Current
                })
                .map(|v| format!("{}.0.0", v.major))
                .next()
        }
        VersionIssue::None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::{tempdir, NamedTempFile};

    #[test]
    fn test_scan_finds_vulnerable_dep() {
        let dir = tempdir().unwrap();
        let cargo = dir.path().join("Cargo.toml");
        std::fs::write(
            &cargo,
            r#"
[package]
name = "my-contract"
version = "0.1.0"
edition = "2021"

[dependencies]
soroban-sdk = "22.0.5"
"#,
        )
        .unwrap();

        let findings = scan(dir.path()).unwrap();
        assert_eq!(findings.len(), 1);
        assert!(findings[0].is_critical());
        assert_eq!(findings[0].crate_name, "soroban-sdk");
    }

    #[test]
    fn test_scan_clean_project_no_findings() {
        let dir = tempdir().unwrap();
        let cargo = dir.path().join("Cargo.toml");
        std::fs::write(
            &cargo,
            r#"
[package]
name = "clean"
version = "0.1.0"
edition = "2021"

[dependencies]
soroban-sdk = "30.0.0"
"#,
        )
        .unwrap();

        let findings = scan(dir.path()).unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn test_scan_eol_dep_reported() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            r#"
[package]
name = "old"
version = "0.1.0"
edition = "2021"

[dependencies]
soroban-sdk = "20.5.0"
"#,
        )
        .unwrap();

        let findings = scan(dir.path()).unwrap();
        assert_eq!(findings.len(), 1);
        assert!(matches!(findings[0].issue, VersionIssue::EndOfLife));
    }
}
