//! Fixer — applies recommended version upgrades to Cargo.toml files.
//!
//! The fixer parses the Cargo.toml with `toml_edit::DocumentMut`, mutates the
//! version strings in place, validates that the resulting TOML re-parses cleanly,
//! and writes the file back. Because `toml_edit` is format-preserving, comments,
//! indentation, and key ordering survive the edit — the diff is minimal and reviewable.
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

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;
use semver::Version;

use crate::db::parse_cargo_version;
use crate::scanner::{DepSection, Finding};

/// Summary of actions taken (or planned in dry-run mode) by the fixer.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FixSummary {
    pub files_modified: usize,
    pub deps_fixed: usize,
    pub deps_skipped_major: usize,
}

/// Apply fixes for all findings that have a `recommended_version`.
/// Returns the number of files modified.
pub fn apply_fixes(findings: &[Finding], dry_run: bool) -> Result<usize> {
    Ok(apply_fixes_detailed(findings, dry_run)?.files_modified)
}

/// Apply fixes for all findings that have a `recommended_version` and return
/// a detailed `FixSummary`.
pub fn apply_fixes_detailed(findings: &[Finding], dry_run: bool) -> Result<FixSummary> {
    // Group findings by manifest path in deterministic order so we do one file write per manifest
    let mut by_file: BTreeMap<&Path, Vec<&Finding>> = BTreeMap::new();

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
        return Ok(FixSummary::default());
    }

    let mut summary = FixSummary::default();

    for (path, file_findings) in &by_file {
        match fix_manifest(path, file_findings, dry_run) {
            Ok(file_summary) => {
                if file_summary.deps_fixed > 0 {
                    summary.files_modified += 1;
                }
                summary.deps_fixed += file_summary.deps_fixed;
                summary.deps_skipped_major += file_summary.deps_skipped_major;
            }
            Err(e) => {
                eprintln!("⚠  Could not fix {}: {}", path.display(), e);
            }
        }
    }

    Ok(summary)
}

struct FileFixOutcome {
    deps_fixed: usize,
    deps_skipped_major: usize,
}

fn fix_manifest(path: &Path, findings: &[&Finding], dry_run: bool) -> Result<FileFixOutcome> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;

    let mut doc: toml_edit::DocumentMut = content
        .parse()
        .with_context(|| format!("re-parsing {}", path.display()))?;

    let mut outcome = FileFixOutcome {
        deps_fixed: 0,
        deps_skipped_major: 0,
    };

    for finding in findings {
        let Some(recommended) = &finding.recommended_version else {
            continue;
        };

        // Safety: only apply patch-level fixes within the same major.
        // If recommended is a different major, skip and suggest manually.
        let effective = finding
            .resolved_version
            .as_deref()
            .unwrap_or(&finding.current_version);
        let current_v = parse_cargo_version(effective);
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
                outcome.deps_skipped_major += 1;
                continue;
            }
        }

        let replacement = format_replacement_version(&finding.current_version, recommended);
        let changed = update_version_in_doc(
            &mut doc,
            &finding.section,
            &finding.dep_key,
            &finding.current_version,
            &replacement,
        );

        if changed {
            outcome.deps_fixed += 1;
            if dry_run {
                println!(
                    "  {} {}  {} {} → {}",
                    "[dry-run]".dimmed(),
                    path.display(),
                    finding.crate_name.bold(),
                    finding.current_version.red(),
                    replacement.green()
                );
            } else {
                println!(
                    "  {}  {} {}  {} → {}",
                    "✓ fixed".green().bold(),
                    path.display().to_string().dimmed(),
                    finding.crate_name.bold(),
                    finding.current_version.red(),
                    replacement.green()
                );
            }
        }
    }

    if outcome.deps_fixed > 0 && !dry_run {
        let new_content = doc.to_string();
        // Safety rule 3: verify the edited TOML re-parses cleanly before writing to disk.
        new_content
            .parse::<toml_edit::DocumentMut>()
            .with_context(|| format!("validating edited TOML for {}", path.display()))?;
        std::fs::write(path, new_content).with_context(|| format!("writing {}", path.display()))?;
    }

    Ok(outcome)
}

/// Preserve leading Cargo version operators (`^`, `=`, `~`) when replacing a version.
fn format_replacement_version(old_version: &str, recommended: &str) -> String {
    let trimmed = old_version.trim();
    if let Some(op) = ["^", "=", "~"]
        .into_iter()
        .find(|op| trimmed.starts_with(op))
    {
        format!("{op}{recommended}")
    } else {
        recommended.to_string()
    }
}

/// Update a dependency's version string inside the exact section of `doc`.
/// Returns true if the value was changed.
fn update_version_in_doc(
    doc: &mut toml_edit::DocumentMut,
    section: &DepSection,
    dep_key: &str,
    old_version: &str,
    new_version: &str,
) -> bool {
    let table = match section {
        DepSection::Dependencies => doc
            .get_mut("dependencies")
            .and_then(|v| v.as_table_like_mut()),
        DepSection::DevDependencies => doc
            .get_mut("dev-dependencies")
            .and_then(|v| v.as_table_like_mut()),
        DepSection::BuildDependencies => doc
            .get_mut("build-dependencies")
            .and_then(|v| v.as_table_like_mut()),
        DepSection::WorkspaceDependencies => doc
            .get_mut("workspace")
            .and_then(|v| v.as_table_like_mut())
            .and_then(|w| w.get_mut("dependencies"))
            .and_then(|v| v.as_table_like_mut()),
        DepSection::Target { target, kind } => doc
            .get_mut("target")
            .and_then(|v| v.as_table_like_mut())
            .and_then(|t| t.get_mut(target))
            .and_then(|v| v.as_table_like_mut())
            .and_then(|cfg| cfg.get_mut(kind))
            .and_then(|v| v.as_table_like_mut()),
    };

    let Some(table) = table else {
        return false;
    };

    let Some(dep) = table.get_mut(dep_key) else {
        return false;
    };

    if let Some(s) = dep.as_str() {
        if s == old_version {
            *dep = toml_edit::value(new_version);
            return true;
        }
    } else if let Some(t) = dep.as_table_like_mut() {
        if let Some(v) = t.get_mut("version") {
            if v.as_str() == Some(old_version) {
                *v = toml_edit::value(new_version);
                return true;
            }
        }
    }

    false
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
        let summary = apply_fixes_detailed(&[finding], false).unwrap();
        assert_eq!(
            summary,
            FixSummary {
                files_modified: 0,
                deps_fixed: 0,
                deps_skipped_major: 1,
            }
        );

        let unchanged = fs::read_to_string(&cargo).unwrap();
        assert!(
            unchanged.contains("22.0.5"),
            "major bump must not be auto-applied"
        );
    }

    #[test]
    fn test_preserves_operator_prefixes() {
        for (old, expected) in [
            ("^22.0.5", "^22.0.11"),
            ("=22.0.5", "=22.0.11"),
            ("~22.0.5", "~22.0.11"),
            ("22.0.5", "22.0.11"),
        ] {
            let dir = TempDir::new().unwrap();
            let cargo = dir.path().join("Cargo.toml");
            fs::write(&cargo, format!("[dependencies]\nsoroban-sdk = \"{old}\"\n")).unwrap();

            let finding = make_finding(&cargo, old, "22.0.11");
            let summary = apply_fixes_detailed(&[finding], false).unwrap();
            assert_eq!(summary.deps_fixed, 1);

            let updated = fs::read_to_string(&cargo).unwrap();
            assert!(
                updated.contains(&format!("\"{expected}\"")),
                "expected {expected} in {updated}"
            );
        }
    }

    #[test]
    fn test_fix_target_specific_and_renamed_dep() {
        let dir = TempDir::new().unwrap();
        let cargo = dir.path().join("Cargo.toml");
        fs::write(
            &cargo,
            r#"[target.'cfg(not(target_family = "wasm"))'.dependencies]
sdk = { package = "soroban-sdk", version = "^22.0.5", features = ["testutils"] }
"#,
        )
        .unwrap();

        let finding = Finding {
            manifest_path: cargo.clone(),
            crate_name: "soroban-sdk".into(),
            dep_key: "sdk".into(),
            section: DepSection::Target {
                target: "cfg(not(target_family = \"wasm\"))".to_string(),
                kind: "dependencies".to_string(),
            },
            current_version: "^22.0.5".into(),
            resolved_version: None,
            issue: VersionIssue::KnownVulnerable {
                min_safe: "22.0.11",
            },
            cves: vec![],
            recommended_version: Some("22.0.11".into()),
        };

        let summary = apply_fixes_detailed(&[finding], false).unwrap();
        assert_eq!(summary.files_modified, 1);
        assert_eq!(summary.deps_fixed, 1);

        let updated = fs::read_to_string(&cargo).unwrap();
        assert!(updated.contains("version = \"^22.0.11\""));
        assert!(updated.contains("package = \"soroban-sdk\""));
    }
}
