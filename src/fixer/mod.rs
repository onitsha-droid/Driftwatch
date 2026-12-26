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

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use colored::Colorize;
use semver::Version;
use serde::Serialize;

use crate::checks::CheckDiagnostic;
use crate::db::parse_cargo_version;
use crate::scanner::{DepSection, Finding};

/// Summary of actions taken (or planned in dry-run mode) by the fixer.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct FixSummary {
    pub files_modified: usize,
    pub deps_fixed: usize,
    pub deps_skipped_major: usize,
    /// Crates whose finding was resolved via `Cargo.lock` (so `cargo update -p <crate>` is needed).
    pub lockfile_crates_to_update: Vec<String>,
}

/// Summary of `[profile.release]` hygiene fixes applied or planned.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct HygieneFixSummary {
    pub files_modified: usize,
    pub keys_added: usize,
}

/// Apply fixes for all findings that have a `recommended_version`.
/// Returns the number of files modified.
pub fn apply_fixes(findings: &[Finding], dry_run: bool) -> Result<usize> {
    Ok(apply_fixes_detailed(findings, dry_run)?.files_modified)
}

/// Apply fixes for all findings that have a `recommended_version` and return
/// a detailed `FixSummary`.
pub fn apply_fixes_detailed(findings: &[Finding], dry_run: bool) -> Result<FixSummary> {
    apply_fixes_with_verbosity(findings, dry_run, true)
}

/// Silent variant of `apply_fixes_detailed` for machine/MCP callers where stdout must stay clean.
pub fn apply_fixes_quiet(findings: &[Finding], dry_run: bool) -> Result<FixSummary> {
    apply_fixes_with_verbosity(findings, dry_run, false)
}

fn apply_fixes_with_verbosity(
    findings: &[Finding],
    dry_run: bool,
    verbose: bool,
) -> Result<FixSummary> {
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
        if verbose {
            println!("{}", "Nothing to fix.".green());
        }
        return Ok(FixSummary::default());
    }

    let mut summary = FixSummary::default();
    let mut lockfile_crates: BTreeSet<String> = BTreeSet::new();

    for (path, file_findings) in &by_file {
        match fix_manifest(path, file_findings, dry_run, verbose) {
            Ok(file_summary) => {
                if file_summary.deps_fixed > 0 {
                    summary.files_modified += 1;
                }
                summary.deps_fixed += file_summary.deps_fixed;
                summary.deps_skipped_major += file_summary.deps_skipped_major;
                lockfile_crates.extend(file_summary.lockfile_crates);
            }
            Err(e) => {
                eprintln!("⚠  Could not fix {}: {}", path.display(), e);
            }
        }
    }

    summary.lockfile_crates_to_update = lockfile_crates.into_iter().collect();
    Ok(summary)
}

struct FileFixOutcome {
    deps_fixed: usize,
    deps_skipped_major: usize,
    lockfile_crates: Vec<String>,
}

fn fix_manifest(
    path: &Path,
    findings: &[&Finding],
    dry_run: bool,
    verbose: bool,
) -> Result<FileFixOutcome> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;

    let mut doc: toml_edit::DocumentMut = content
        .parse()
        .with_context(|| format!("re-parsing {}", path.display()))?;

    let mut outcome = FileFixOutcome {
        deps_fixed: 0,
        deps_skipped_major: 0,
        lockfile_crates: Vec::new(),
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
                if verbose {
                    println!(
                        "  {} {} {} → {} requires a major version bump — apply manually.",
                        "↑ SKIP".yellow(),
                        finding.crate_name,
                        finding.current_version.red(),
                        recommended.green()
                    );
                }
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
            if finding.resolved_version.is_some() {
                outcome.lockfile_crates.push(finding.crate_name.clone());
            }
            if verbose {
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

/// Apply `[profile.release]` Soroban security & WASM hygiene fixes for `SOROBAN-001`
/// and `SOROBAN-002` diagnostics.
pub fn apply_profile_hygiene_fixes(
    diagnostics: &[CheckDiagnostic],
    dry_run: bool,
) -> Result<HygieneFixSummary> {
    apply_profile_hygiene_with_verbosity(diagnostics, dry_run, true)
}

/// Silent variant of `apply_profile_hygiene_fixes` for machine/MCP callers.
pub fn apply_profile_hygiene_fixes_quiet(
    diagnostics: &[CheckDiagnostic],
    dry_run: bool,
) -> Result<HygieneFixSummary> {
    apply_profile_hygiene_with_verbosity(diagnostics, dry_run, false)
}

fn apply_profile_hygiene_with_verbosity(
    diagnostics: &[CheckDiagnostic],
    dry_run: bool,
    verbose: bool,
) -> Result<HygieneFixSummary> {
    let target_paths: BTreeSet<PathBuf> = diagnostics
        .iter()
        .filter(|d| matches!(d.rule_id.as_str(), "SOROBAN-001" | "SOROBAN-002"))
        .map(|d| d.path.clone())
        .collect();

    if target_paths.is_empty() {
        return Ok(HygieneFixSummary::default());
    }

    let mut summary = HygieneFixSummary::default();
    for path in target_paths {
        let added = fix_release_profile_manifest(&path, dry_run, verbose)?;
        if added > 0 {
            summary.files_modified += 1;
            summary.keys_added += added;
        }
    }

    Ok(summary)
}

fn fix_release_profile_manifest(path: &Path, dry_run: bool, verbose: bool) -> Result<usize> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut doc: toml_edit::DocumentMut = content
        .parse()
        .with_context(|| format!("parsing {}", path.display()))?;

    let root_table = doc.as_table_mut();
    if !root_table.contains_key("profile") {
        let mut profile = toml_edit::Table::new();
        profile.set_implicit(true);
        root_table.insert("profile", toml_edit::Item::Table(profile));
    }

    let profile_table = root_table
        .get_mut("profile")
        .and_then(|v| v.as_table_mut())
        .with_context(|| format!("[profile] in {} is not a table", path.display()))?;

    if !profile_table.contains_key("release") {
        profile_table.insert("release", toml_edit::Item::Table(toml_edit::Table::new()));
    }

    let release = profile_table
        .get_mut("release")
        .and_then(|v| v.as_table_mut())
        .with_context(|| format!("[profile.release] in {} is not a table", path.display()))?;

    let mut added_keys: Vec<&'static str> = Vec::new();

    if release.get("overflow-checks").and_then(|v| v.as_bool()) != Some(true) {
        if let Some(existing) = release.get_mut("overflow-checks") {
            *existing = toml_edit::value(true);
        } else {
            release.insert("overflow-checks", toml_edit::value(true));
        }
        added_keys.push("overflow-checks = true");
    }
    if !release.contains_key("opt-level") {
        release.insert("opt-level", toml_edit::value("z"));
        added_keys.push("opt-level = \"z\"");
    }
    if !release.contains_key("debug") {
        release.insert("debug", toml_edit::value(0));
        added_keys.push("debug = 0");
    }
    if !release.contains_key("strip") {
        release.insert("strip", toml_edit::value("symbols"));
        added_keys.push("strip = \"symbols\"");
    }
    if !release.contains_key("debug-assertions") {
        release.insert("debug-assertions", toml_edit::value(false));
        added_keys.push("debug-assertions = false");
    }
    if !release.contains_key("panic") {
        release.insert("panic", toml_edit::value("abort"));
        added_keys.push("panic = \"abort\"");
    }
    if !release.contains_key("codegen-units") {
        release.insert("codegen-units", toml_edit::value(1));
        added_keys.push("codegen-units = 1");
    }
    if !release.contains_key("lto") {
        release.insert("lto", toml_edit::value(true));
        added_keys.push("lto = true");
    }

    if added_keys.is_empty() {
        return Ok(0);
    }

    if dry_run {
        if verbose {
            println!(
                "  {} {}  [profile.release] += {}",
                "[dry-run]".dimmed(),
                path.display(),
                added_keys.join(", ").green()
            );
        }
    } else {
        let new_content = doc.to_string();
        new_content
            .parse::<toml_edit::DocumentMut>()
            .with_context(|| format!("validating edited TOML for {}", path.display()))?;
        std::fs::write(path, new_content).with_context(|| format!("writing {}", path.display()))?;
        if verbose {
            println!(
                "  {}  {}  [profile.release] += {}",
                "✓ fixed".green().bold(),
                path.display().to_string().dimmed(),
                added_keys.join(", ").green()
            );
        }
    }

    Ok(added_keys.len())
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
            custom_cves: vec![],
            custom_min_safe: None,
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
            custom_cves: vec![],
            custom_min_safe: None,
            recommended_version: Some("30.0.0".into()),
        };
        let summary = apply_fixes_detailed(&[finding], false).unwrap();
        assert_eq!(
            summary,
            FixSummary {
                files_modified: 0,
                deps_fixed: 0,
                deps_skipped_major: 1,
                lockfile_crates_to_update: vec![],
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
            custom_cves: vec![],
            custom_min_safe: None,
            recommended_version: Some("22.0.11".into()),
        };

        let summary = apply_fixes_detailed(&[finding], false).unwrap();
        assert_eq!(summary.files_modified, 1);
        assert_eq!(summary.deps_fixed, 1);

        let updated = fs::read_to_string(&cargo).unwrap();
        assert!(updated.contains("version = \"^22.0.11\""));
        assert!(updated.contains("package = \"soroban-sdk\""));
    }

    #[test]
    fn test_hygiene_fixer_adds_and_patches_release_profile_preserving_comments() {
        let dir = TempDir::new().unwrap();
        let cargo = dir.path().join("Cargo.toml");
        fs::write(
            &cargo,
            r#"# Workspace root
[workspace]
members = ["contracts/vault"]

[profile.release]
# Keep my comment
overflow-checks = false
"#,
        )
        .unwrap();

        let diags = vec![
            crate::checks::CheckDiagnostic {
                rule_id: "SOROBAN-001".into(),
                category: crate::checks::CheckCategory::SecurityHygiene,
                severity: crate::checks::CheckSeverity::Error,
                path: cargo.clone(),
                title: "Missing overflow-checks".into(),
                message: "msg".into(),
                remediation: "rem".into(),
                fixable: true,
            },
            crate::checks::CheckDiagnostic {
                rule_id: "SOROBAN-002".into(),
                category: crate::checks::CheckCategory::SecurityHygiene,
                severity: crate::checks::CheckSeverity::Warning,
                path: cargo.clone(),
                title: "Incomplete release profile".into(),
                message: "msg".into(),
                remediation: "rem".into(),
                fixable: true,
            },
        ];

        // Dry run leaves file untouched
        let dry = apply_profile_hygiene_fixes(&diags, true).unwrap();
        assert_eq!(dry.files_modified, 1);
        assert_eq!(dry.keys_added, 8);
        assert!(fs::read_to_string(&cargo)
            .unwrap()
            .contains("overflow-checks = false"));

        // Real run updates file and preserves comments
        let real = apply_profile_hygiene_fixes(&diags, false).unwrap();
        assert_eq!(real.files_modified, 1);
        assert_eq!(real.keys_added, 8);

        let updated = fs::read_to_string(&cargo).unwrap();
        assert!(updated.contains("# Keep my comment"));
        assert!(updated.contains("overflow-checks = true"));
        assert!(updated.contains("opt-level = \"z\""));
        assert!(updated.contains("lto = true"));
        assert!(updated.contains("panic = \"abort\""));
    }

    #[test]
    fn test_fix_records_lockfile_crates_to_update() {
        let dir = TempDir::new().unwrap();
        let cargo = dir.path().join("Cargo.toml");
        fs::write(&cargo, "[dependencies]\nsoroban-sdk = \"22\"\n").unwrap();

        let mut finding = make_finding(&cargo, "22", "22.0.11");
        finding.resolved_version = Some("22.0.5".into());

        let summary = apply_fixes_detailed(&[finding], false).unwrap();
        assert_eq!(summary.deps_fixed, 1);
        assert_eq!(summary.lockfile_crates_to_update, vec!["soroban-sdk"]);
    }
}
