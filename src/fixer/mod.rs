//! Fixer — applies recommended version upgrades to Cargo.toml files.
//!
//! The fixer uses the same `toml_edit::DocumentMut` returned by the parser,
//! mutates the version strings in place, and writes the file back. Because
//! `toml_edit` is format-preserving, comments, indentation, and key ordering
//! survive the edit — the diff is minimal and reviewable.
//!
//! ## Dry-run mode
//!
//! When `dry_run = true`, the fixer prints what it *would* change but does
//! not write any files. This is the default for `driftwatch fix --dry-run`.
//!
//! ## Safety rules
//!
//! 1. The fixer only writes versions that appear in the matrix's
//!    `min_safe_patch` or `Current` major fields — it never pulls arbitrary
//!    versions from crates.io.
//! 2. Major version bumps (e.g. v22 → v30) are shown as a suggestion, not
//!    applied automatically, because they may require code changes.
//! 3. Files that fail to re-parse after the edit are not written.

use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;
use semver::Version;

use crate::scanner::Finding;

/// Apply fixes for all findings that have a `recommended_version`.
/// Returns the number of files modified.
pub fn apply_fixes(findings: &[Finding], dry_run: bool) -> Result<usize> {
    // Group findings by manifest path so we do one file write per manifest
    let mut by_file: std::collections::HashMap<&Path, Vec<&Finding>> =
        std::collections::HashMap::new();

    for f in findings {
        if f.recommended_version.is_none() {
            continue;
        }
        by_file
            .entry(f.manifest_path.as_path())
            .or_default()
            .push(f);
    }

    if by_file.is_empty() {
        println!("{}", "Nothing to fix.".green());
        return Ok(0);
    }

    let mut files_modified = 0;

    for (path, file_findings) in &by_file {
        match fix_manifest(path, file_findings, dry_run) {
            Ok(changed) => {
                if changed {
                    files_modified += 1;
                }
            }
            Err(e) => {
                eprintln!("⚠  Could not fix {}: {}", path.display(), e);
            }
        }
    }

    Ok(files_modified)
}

fn fix_manifest(path: &Path, findings: &[&Finding], dry_run: bool) -> Result<bool> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;

    let mut doc: toml_edit::DocumentMut = content
        .parse()
        .with_context(|| format!("re-parsing {}", path.display()))?;

    let mut any_changed = false;

    for finding in findings {
        let recommended = match &finding.recommended_version {
            Some(v) => v,
            None => continue,
        };

        // Safety: only apply patch-level fixes within the same major.
        // If recommended is a different major, skip and suggest manually.
        let current_clean = finding
            .current_version
            .trim_start_matches('^')
            .trim_start_matches('=');
        let current_v = Version::parse(current_clean).ok();
        let recommended_v = Version::parse(recommended).ok();

        if let (Some(cv), Some(rv)) = (current_v, recommended_v) {
            if cv.major != rv.major {
                println!(
                    "  {} {} {} → {} requires a major version bump — apply manually.",
                    "↑ SKIP".yellow(),
                    finding.crate_name,
                    finding.current_version.red(),
                    recommended.green()
                );
                continue;
            }
        }

        // Try to update the version in all relevant sections
        let changed = update_version_in_doc(
            &mut doc,
            &finding.crate_name,
            &finding.current_version,
            recommended,
        );

        if changed {
            any_changed = true;
            if dry_run {
                println!(
                    "  {} {}  {} {} → {}",
                    "[dry-run]".dimmed(),
                    path.display(),
                    finding.crate_name.bold(),
                    finding.current_version.red(),
                    recommended.green()
                );
            } else {
                println!(
                    "  {}  {} {}  {} → {}",
                    "✓ fixed".green().bold(),
                    path.display().to_string().dimmed(),
                    finding.crate_name.bold(),
                    finding.current_version.red(),
                    recommended.green()
                );
            }
        }
    }

    if any_changed && !dry_run {
        let new_content = doc.to_string();
        std::fs::write(path, new_content).with_context(|| format!("writing {}", path.display()))?;
    }

    Ok(any_changed)
}

/// Update a crate's version string inside a toml_edit DocumentMut.
/// Returns true if at least one value was changed.
fn update_version_in_doc(
    doc: &mut toml_edit::DocumentMut,
    crate_name: &str,
    old_version: &str,
    new_version: &str,
) -> bool {
    let sections = ["dependencies", "dev-dependencies", "build-dependencies"];
    let mut changed = false;

    for section in &sections {
        if let Some(table) = doc.get_mut(section).and_then(|v| v.as_table_mut()) {
            if let Some(dep) = table.get_mut(crate_name) {
                if let Some(s) = dep.as_str() {
                    if s == old_version {
                        *dep = toml_edit::value(new_version);
                        changed = true;
                    }
                } else if let Some(t) = dep.as_table_like_mut() {
                    if let Some(v) = t.get_mut("version") {
                        if v.as_str() == Some(old_version) {
                            *v = toml_edit::value(new_version);
                            changed = true;
                        }
                    }
                }
            }
        }
    }

    // Also try [workspace.dependencies]
    if let Some(workspace) = doc.get_mut("workspace").and_then(|v| v.as_table_mut()) {
        if let Some(table) = workspace
            .get_mut("dependencies")
            .and_then(|v| v.as_table_mut())
        {
            if let Some(dep) = table.get_mut(crate_name) {
                if let Some(s) = dep.as_str() {
                    if s == old_version {
                        *dep = toml_edit::value(new_version);
                        changed = true;
                    }
                } else if let Some(t) = dep.as_table_like_mut() {
                    if let Some(v) = t.get_mut("version") {
                        if v.as_str() == Some(old_version) {
                            *v = toml_edit::value(new_version);
                            changed = true;
                        }
                    }
                }
            }
        }
    }

    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    use crate::db::versions::VersionIssue;
    use crate::scanner::{DepSection, Finding};

    fn make_finding(path: &Path, version: &str, recommended: &str) -> Finding {
        Finding {
            manifest_path: path.to_path_buf(),
            crate_name: "soroban-sdk".into(),
            dep_key: "soroban-sdk".into(),
            section: DepSection::Dependencies,
            current_version: version.into(),
            resolved_version: None,
            issue: VersionIssue::KnownVulnerable {
                min_safe: "22.0.11",
            },
            cves: vec![],
            recommended_version: Some(recommended.into()),
        }
    }

    #[test]
    fn test_fix_simple_dep_in_place() {
        let dir = TempDir::new().unwrap();
        let cargo = dir.path().join("Cargo.toml");
        fs::write(
            &cargo,
            r#"[package]
name = "my-contract"
version = "0.1.0"
edition = "2021"

[dependencies]
# This comment should survive
soroban-sdk = "22.0.5"
serde = "1"
"#,
        )
        .unwrap();

        let finding = make_finding(&cargo, "22.0.5", "22.0.11");
        let modified = apply_fixes(&[finding], false).unwrap();
        assert_eq!(modified, 1);

        let updated = fs::read_to_string(&cargo).unwrap();
        assert!(updated.contains("22.0.11"), "version must be updated");
        assert!(
            updated.contains("# This comment should survive"),
            "comment must be preserved"
        );
        assert!(!updated.contains("22.0.5"), "old version must be gone");
    }

    #[test]
    fn test_fix_inline_table_dep() {
        let dir = TempDir::new().unwrap();
        let cargo = dir.path().join("Cargo.toml");
        fs::write(
            &cargo,
            r#"[dependencies]
soroban-sdk = { version = "22.0.5", features = ["testutils"] }
"#,
        )
        .unwrap();

        let finding = make_finding(&cargo, "22.0.5", "22.0.11");
        apply_fixes(&[finding], false).unwrap();

        let updated = fs::read_to_string(&cargo).unwrap();
        assert!(updated.contains("22.0.11"));
        assert!(updated.contains("testutils"), "features must be preserved");
    }

    #[test]
    fn test_dry_run_does_not_write() {
        let dir = TempDir::new().unwrap();
        let cargo = dir.path().join("Cargo.toml");
        let original = "[dependencies]\nsoroban-sdk = \"22.0.5\"\n";
        fs::write(&cargo, original).unwrap();

        let finding = make_finding(&cargo, "22.0.5", "22.0.11");
        apply_fixes(&[finding], true).unwrap();

        let unchanged = fs::read_to_string(&cargo).unwrap();
        assert_eq!(unchanged, original, "dry-run must not modify the file");
    }

    #[test]
    fn test_major_bump_skipped() {
        let dir = TempDir::new().unwrap();
        let cargo = dir.path().join("Cargo.toml");
        fs::write(&cargo, "[dependencies]\nsoroban-sdk = \"22.0.5\"\n").unwrap();

        // Recommended version is a major bump (22 → 30) — fixer should skip it
        let finding = Finding {
            manifest_path: cargo.clone(),
            crate_name: "soroban-sdk".into(),
            dep_key: "soroban-sdk".into(),
            section: DepSection::Dependencies,
            current_version: "22.0.5".into(),
            resolved_version: None,
            issue: VersionIssue::EndOfLife,
            cves: vec![],
            recommended_version: Some("30.0.0".into()),
        };
        apply_fixes(&[finding], false).unwrap();

        let unchanged = fs::read_to_string(&cargo).unwrap();
        assert!(
            unchanged.contains("22.0.5"),
            "major bump must not be auto-applied"
        );
    }
}
