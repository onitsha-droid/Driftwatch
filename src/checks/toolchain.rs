//! Local `stellar-cli`, GitHub Actions workflow, and `rust-toolchain.toml` alignment checks.
//!
//! - `SOROBAN-005`: Installed `stellar` / `soroban` CLI major mismatches workspace `soroban-sdk`
//! - `SOROBAN-006`: CI workflow pins a `stellar-cli` / `soroban-cli` major that mismatches `soroban-sdk`
//! - `SOROBAN-007`: `rust-toolchain.toml` missing or outdated Soroban WASM target

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use semver::Version;
use toml_edit::DocumentMut;

use crate::checks::{CheckCategory, CheckDiagnostic, CheckSeverity, DoctorOptions};
use crate::db::parse_cargo_version;
use crate::db::versions::paired_cli_major_for;
use crate::scanner::finder;
use crate::scanner::lockfile::LockfileIndex;
use crate::scanner::toml_parser;

/// Check local CLI, CI workflows, and `rust-toolchain.toml` alignment against `soroban-sdk`.
pub fn check_toolchain_alignment(
    root: &Path,
    options: &DoctorOptions,
) -> Result<Vec<CheckDiagnostic>> {
    let Some((sdk_major, anchor_manifest)) =
        detect_primary_sdk_major(root, &options.exclude, options.ignore_lockfile)?
    else {
        return Ok(Vec::new());
    };

    let expected_cli_major = paired_cli_major_for("soroban-sdk", sdk_major)
        .or_else(|| (sdk_major >= 20).then_some(sdk_major));

    let mut diagnostics = Vec::new();

    if options.check_local_cli {
        if let Some(expected) = expected_cli_major {
            if let Some(cli_ver) = detect_cli_version(options.cli_version_override.as_deref()) {
                if cli_ver.major != expected {
                    diagnostics.push(CheckDiagnostic {
                        rule_id: "SOROBAN-005".to_string(),
                        category: CheckCategory::ToolchainAlignment,
                        severity: CheckSeverity::Error,
                        path: anchor_manifest.clone(),
                        title: "Installed `stellar-cli` major mismatches `soroban-sdk`".to_string(),
                        message: format!(
                            "Installed `stellar` CLI is v{cli_ver} (major {}), but workspace uses `soroban-sdk` v{sdk_major} which pairs with `stellar-cli` v{expected}.",
                            cli_ver.major
                        ),
                        remediation: format!(
                            "Install matching CLI: `cargo install --locked stellar-cli --version ^{expected}.0.0`"
                        ),
                        fixable: false,
                    });
                }
            }
        }
    }

    if let Some(expected) = expected_cli_major {
        check_ci_workflows(root, expected, sdk_major, &mut diagnostics);
    }

    check_rust_toolchain_toml(root, sdk_major, &mut diagnostics);

    Ok(diagnostics)
}

fn detect_primary_sdk_major(
    root: &Path,
    extra_excludes: &[String],
    ignore_lockfile: bool,
) -> Result<Option<(u64, PathBuf)>> {
    let manifest_paths = finder::find_manifests_with_excludes(root, extra_excludes)?;
    let lockfile_index = if ignore_lockfile {
        LockfileIndex::default()
    } else {
        LockfileIndex::from_root(root, extra_excludes)
    };

    let mut best: Option<(u64, PathBuf)> = None;
    for path in manifest_paths {
        let Ok(manifest) = toml_parser::parse_manifest(&path) else {
            continue;
        };
        for dep in &manifest.deps {
            if dep.name != "soroban-sdk" {
                continue;
            }
            let resolved = if ignore_lockfile {
                None
            } else {
                lockfile_index
                    .resolve(&manifest.path, &dep.name, &dep.version)
                    .map(|v| v.to_string())
            };
            let effective = resolved.as_deref().unwrap_or(&dep.version);
            if let Some(v) = parse_cargo_version(effective) {
                match &best {
                    Some((cur, _)) if *cur >= v.major => {}
                    _ => best = Some((v.major, path.clone())),
                }
            }
        }
    }

    Ok(best)
}

fn detect_cli_version(override_str: Option<&str>) -> Option<Version> {
    if let Some(raw) = override_str {
        return extract_first_semver(raw);
    }

    for bin in ["stellar", "soroban"] {
        if let Ok(output) = Command::new(bin).arg("--version").output() {
            if output.status.success() {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                if let Some(ver) = extract_first_semver(&combined) {
                    return Some(ver);
                }
            }
        }
    }

    None
}

fn extract_first_semver(text: &str) -> Option<Version> {
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-');
        let cleaned = cleaned.strip_prefix('v').unwrap_or(cleaned);
        if let Ok(v) = Version::parse(cleaned) {
            return Some(v);
        }
    }
    None
}

fn check_ci_workflows(
    root: &Path,
    expected_cli_major: u64,
    sdk_major: u64,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    let workflows_dir = root.join(".github/workflows");
    let Ok(entries) = std::fs::read_dir(&workflows_dir) else {
        return;
    };

    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("yml" | "yaml")
            )
        })
        .collect();
    paths.sort();

    for wf_path in paths {
        let Ok(content) = std::fs::read_to_string(&wf_path) else {
            continue;
        };
        if let Some(pinned) = extract_ci_cli_pin(&content) {
            if pinned.major != expected_cli_major {
                diagnostics.push(CheckDiagnostic {
                    rule_id: "SOROBAN-006".to_string(),
                    category: CheckCategory::ToolchainAlignment,
                    severity: CheckSeverity::Warning,
                    path: wf_path,
                    title: "CI workflow pins mismatched `stellar-cli` version".to_string(),
                    message: format!(
                        "Workflow pins `stellar-cli` / `soroban-cli` v{pinned} (major {}), but workspace uses `soroban-sdk` v{sdk_major} (expects CLI v{expected_cli_major}).",
                        pinned.major
                    ),
                    remediation: format!(
                        "Update the CI workflow pin to `stellar-cli` v{expected_cli_major}."
                    ),
                    fixable: false,
                });
            }
        }
    }
}

fn extract_ci_cli_pin(content: &str) -> Option<Version> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if !(trimmed.contains("stellar-cli") || trimmed.contains("soroban-cli")) {
            continue;
        }
        for marker in ["stellar-cli@", "soroban-cli@", "stellar-cli:", "soroban-cli:"] {
            if let Some(idx) = trimmed.find(marker) {
                let after = &trimmed[idx + marker.len()..];
                if let Some(v) = extract_first_semver(after) {
                    return Some(v);
                }
            }
        }
        if let Some(idx) = trimmed.find("--version") {
            let after = &trimmed[idx + "--version".len()..];
            if let Some(v) = extract_first_semver(after) {
                return Some(v);
            }
        }
    }
    None
}

fn check_rust_toolchain_toml(
    root: &Path,
    sdk_major: u64,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    let toolchain_path = root.join("rust-toolchain.toml");
    let Ok(raw) = std::fs::read_to_string(&toolchain_path) else {
        return;
    };
    let Ok(doc) = raw.parse::<DocumentMut>() else {
        return;
    };

    let Some(targets) = doc
        .get("toolchain")
        .and_then(|t| t.as_table_like())
        .and_then(|t| t.get("targets"))
        .and_then(|t| t.as_array())
    else {
        return;
    };

    let target_strs: Vec<&str> = targets.iter().filter_map(|v| v.as_str()).collect();
    let has_v1 = target_strs.contains(&"wasm32v1-none");
    let has_unknown = target_strs.contains(&"wasm32-unknown-unknown");

    if !has_v1 && !has_unknown {
        diagnostics.push(CheckDiagnostic {
            rule_id: "SOROBAN-007".to_string(),
            category: CheckCategory::ToolchainAlignment,
            severity: CheckSeverity::Warning,
            path: toolchain_path,
            title: "Missing Soroban WASM target in `rust-toolchain.toml`".to_string(),
            message: "`[toolchain].targets` does not include `wasm32v1-none` or `wasm32-unknown-unknown`.".to_string(),
            remediation: "Add `\"wasm32v1-none\"` to `[toolchain].targets` in `rust-toolchain.toml`.".to_string(),
            fixable: false,
        });
    } else if sdk_major >= 23 && has_unknown && !has_v1 {
        diagnostics.push(CheckDiagnostic {
            rule_id: "SOROBAN-007".to_string(),
            category: CheckCategory::ToolchainAlignment,
            severity: CheckSeverity::Warning,
            path: toolchain_path,
            title: "Legacy WASM target in `rust-toolchain.toml` for `soroban-sdk` v23+".to_string(),
            message: format!(
                "`rust-toolchain.toml` targets `wasm32-unknown-unknown` while workspace uses `soroban-sdk` v{sdk_major}."
            ),
            remediation: "Migrate `[toolchain].targets` to `\"wasm32v1-none\"` for Soroban SDK v23+.".to_string(),
            fixable: false,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_cli_workflow_and_toolchain_alignment_checks() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n",
        )
        .unwrap();

        std::fs::create_dir_all(dir.path().join(".github/workflows")).unwrap();
        std::fs::write(
            dir.path().join(".github/workflows/ci.yml"),
            "steps:\n  - run: cargo install --locked stellar-cli --version 22.0.1\n",
        )
        .unwrap();

        std::fs::write(
            dir.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.85.0\"\ntargets = [\"wasm32-unknown-unknown\"]\n",
        )
        .unwrap();

        let opts = DoctorOptions {
            check_local_cli: true,
            cli_version_override: Some("stellar 22.6.0 (abc)".to_string()),
            ..Default::default()
        };

        let diags = check_toolchain_alignment(dir.path(), &opts).unwrap();
        let ids: Vec<&str> = diags.iter().map(|d| d.rule_id.as_str()).collect();
        assert!(ids.contains(&"SOROBAN-005"));
        assert!(ids.contains(&"SOROBAN-006"));
        assert!(ids.contains(&"SOROBAN-007"));
    }

    #[test]
    fn test_aligned_cli_produces_no_diagnostics() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.85.0\"\ntargets = [\"wasm32v1-none\"]\n",
        )
        .unwrap();

        let opts = DoctorOptions {
            check_local_cli: true,
            cli_version_override: Some("stellar 30.1.0".to_string()),
            ..Default::default()
        };

        let diags = check_toolchain_alignment(dir.path(), &opts).unwrap();
        assert!(diags.is_empty(), "expected no diagnostics, got: {diags:?}");
    }
}
