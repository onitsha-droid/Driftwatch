pub mod finder;
pub mod lockfile;
pub mod toml_parser;

use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::config::DriftwatchConfig;
use crate::db::{
    cves::cves_for,
    overlay::{ExternalDb, OwnedCveEntry, OwnedVersionIssue},
    versions::{status_for_version, VersionIssue},
};
use lockfile::LockfileIndex;
pub use toml_parser::DepSection;
use toml_parser::ParsedManifest;

/// Options controlling how a workspace scan is performed.
#[derive(Debug, Default, Clone)]
pub struct ScanOptions {
    /// Directory names to exclude in addition to the built-in exclusions.
    pub exclude: Vec<String>,
    /// When true, do not consult `Cargo.lock` for resolved versions.
    pub ignore_lockfile: bool,
    /// Optional path to an external JSON database overlay.
    pub db_path: Option<PathBuf>,
}

/// A single finding from the scan — one dependency in one file.
#[derive(Debug)]
pub struct Finding {
    pub manifest_path: std::path::PathBuf,
    pub crate_name: String,
    /// Key as written in Cargo.toml (differs from `crate_name` when renamed).
    pub dep_key: String,
    pub section: DepSection,
    pub current_version: String,
    /// Exact version resolved from `Cargo.lock`, when available.
    pub resolved_version: Option<String>,
    pub issue: VersionIssue,
    pub cves: Vec<&'static crate::db::cves::CveEntry>,
    /// Additional CVEs loaded from an external `--db` overlay.
    pub custom_cves: Vec<OwnedCveEntry>,
    /// Owned `min_safe` string when loaded from an external `--db` overlay.
    pub custom_min_safe: Option<String>,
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

    /// Return the minimum safe version string for `KnownVulnerable` findings,
    /// supporting both built-in static strings and external `--db` overlays.
    pub fn min_safe_version(&self) -> Option<&str> {
        if let Some(ref custom) = self.custom_min_safe {
            return Some(custom.as_str());
        }
        match self.issue {
            VersionIssue::KnownVulnerable { min_safe } if !min_safe.is_empty() => Some(min_safe),
            _ => None,
        }
    }
}

/// Run a full scan over a directory tree with default options.
/// Returns one Finding per (manifest, dep) pair that has an issue.
pub fn scan(root: &Path) -> Result<Vec<Finding>> {
    scan_with_options(root, &ScanOptions::default())
}

/// Run a full scan over a directory tree with explicit `ScanOptions`.
pub fn scan_with_options(root: &Path, options: &ScanOptions) -> Result<Vec<Finding>> {
    let config = DriftwatchConfig::load_from_root(root)?;
    let mut effective_excludes = options.exclude.clone();
    effective_excludes.extend(config.exclude.iter().cloned());

    let manifest_paths = finder::find_manifests_with_excludes(root, &effective_excludes)?;
    let lockfile_index = if options.ignore_lockfile {
        LockfileIndex::default()
    } else {
        LockfileIndex::from_root(root, &effective_excludes)
    };
    let mut all_findings = Vec::new();

    let effective_db_path = options.db_path.clone().or_else(|| {
        std::env::var_os("DRIFTWATCH_DB")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let external_db = match effective_db_path {
        Some(ref db_path) => Some(ExternalDb::load_merged(db_path)?),
        None => None,
    };

    for path in &manifest_paths {
        match toml_parser::parse_manifest(path) {
            Ok(manifest) => {
                let findings = match external_db.as_ref() {
                    Some(db) => analyse_manifest_with_db(
                        &manifest,
                        &lockfile_index,
                        options.ignore_lockfile,
                        db,
                    ),
                    None => analyse_manifest(&manifest, &lockfile_index, options.ignore_lockfile),
                };
                all_findings.extend(findings);
            }
            Err(e) => {
                eprintln!("⚠  Could not parse {}: {}", path.display(), e);
            }
        }
    }

    if !config.ignore_crates.is_empty() {
        all_findings.retain(|f| !config.ignore_crates.iter().any(|c| c == &f.crate_name));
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

fn analyse_manifest(
    manifest: &ParsedManifest,
    lockfile_index: &LockfileIndex,
    ignore_lockfile: bool,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    for dep in &manifest.deps {
        let resolved_version = if ignore_lockfile {
            None
        } else {
            lockfile_index
                .resolve(&manifest.path, &dep.name, &dep.version)
                .map(|v| v.to_string())
        };

        let effective_version = resolved_version.as_deref().unwrap_or(&dep.version);

        let Some((entry, issue)) = status_for_version(&dep.name, effective_version) else {
            continue;
        };
        if matches!(issue, VersionIssue::None) {
            continue;
        }

        let cves = cves_for(&dep.name, effective_version);
        let recommended = recommended_version(&dep.name, &issue, entry);

        findings.push(Finding {
            manifest_path: manifest.path.clone(),
            crate_name: dep.name.clone(),
            dep_key: dep.dep_key.clone(),
            section: dep.section.clone(),
            current_version: dep.version.clone(),
            resolved_version,
            issue,
            cves,
            custom_cves: Vec::new(),
            custom_min_safe: None,
            recommended_version: recommended,
        });
    }

    findings
}

fn analyse_manifest_with_db(
    manifest: &ParsedManifest,
    lockfile_index: &LockfileIndex,
    ignore_lockfile: bool,
    db: &ExternalDb,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    for dep in &manifest.deps {
        let resolved_version = if ignore_lockfile {
            None
        } else {
            lockfile_index
                .resolve(&manifest.path, &dep.name, &dep.version)
                .map(|v| v.to_string())
        };

        let effective_version = resolved_version.as_deref().unwrap_or(&dep.version);

        let Some((_entry, owned_issue)) = db.status_for_version(&dep.name, effective_version)
        else {
            continue;
        };

        let (issue, custom_min_safe, recommended) = match owned_issue {
            OwnedVersionIssue::None => continue,
            OwnedVersionIssue::SecurityOnly => (
                VersionIssue::SecurityOnly,
                None,
                db.recommended_current_major(&dep.name),
            ),
            OwnedVersionIssue::EndOfLife => (
                VersionIssue::EndOfLife,
                None,
                db.recommended_current_major(&dep.name),
            ),
            OwnedVersionIssue::KnownVulnerable { min_safe } => (
                VersionIssue::KnownVulnerable { min_safe: "" },
                Some(min_safe.clone()),
                Some(min_safe),
            ),
        };

        let custom_cves = db
            .cves_for(&dep.name, effective_version)
            .into_iter()
            .cloned()
            .collect();

        findings.push(Finding {
            manifest_path: manifest.path.clone(),
            crate_name: dep.name.clone(),
            dep_key: dep.dep_key.clone(),
            section: dep.section.clone(),
            current_version: dep.version.clone(),
            resolved_version,
            issue,
            cves: Vec::new(),
            custom_cves,
            custom_min_safe,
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
    use tempfile::tempdir;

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

    #[test]
    fn test_scan_uses_cargo_lock_when_patched() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"22\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"soroban-sdk\"\nversion = \"22.0.11\"\n",
        )
        .unwrap();

        let findings = scan(dir.path()).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].issue, VersionIssue::SecurityOnly);
        assert_eq!(findings[0].resolved_version.as_deref(), Some("22.0.11"));
    }

    #[test]
    fn test_scan_uses_cargo_lock_when_vulnerable() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"22\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"soroban-sdk\"\nversion = \"22.0.5\"\n",
        )
        .unwrap();

        let findings = scan(dir.path()).unwrap();
        assert_eq!(findings.len(), 1);
        assert!(findings[0].is_critical());
        assert_eq!(findings[0].resolved_version.as_deref(), Some("22.0.5"));
    }

    #[test]
    fn test_scan_with_exclude_skips_dir() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("examples")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"root\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("examples/Cargo.toml"),
            "[package]\nname = \"ex\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"20.0.0\"\n",
        )
        .unwrap();

        let findings = scan_with_options(
            dir.path(),
            &ScanOptions {
                exclude: vec!["examples".to_string()],
                ignore_lockfile: false,
                db_path: None,
            },
        )
        .unwrap();
        assert!(findings.is_empty());
    }
}
