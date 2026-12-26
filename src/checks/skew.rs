//! Workspace cross-crate SDK skew, transitive `Cargo.lock` duplicate-SDK
//! culprit detection (`SOROBAN-004`), and OpenZeppelin Stellar Contracts
//! alignment (`SOROBAN-010`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use toml_edit::DocumentMut;

use crate::checks::{CheckCategory, CheckDiagnostic, CheckSeverity};
use crate::db::parse_cargo_version;
use crate::db::versions::{OZ_CURRENT_MINOR, OZ_STELLAR_CRATES};
use crate::scanner::finder;
use crate::scanner::lockfile::LockfileIndex;
use crate::scanner::toml_parser;

const PROTOCOL_COUPLED_CRATES: &[&str] = &[
    "soroban-sdk",
    "soroban-spec",
    "soroban-token-sdk",
    "stellar-xdr",
];

/// Check for major-version skew across workspace members and companion crates.
pub fn check_workspace_skew(
    root: &Path,
    extra_excludes: &[String],
    ignore_lockfile: bool,
) -> Result<Vec<CheckDiagnostic>> {
    let manifest_paths = finder::find_manifests_with_excludes(root, extra_excludes)?;
    let lockfile_index = if ignore_lockfile {
        LockfileIndex::default()
    } else {
        LockfileIndex::from_root(root, extra_excludes)
    };

    let mut workspace_roots: BTreeSet<PathBuf> = BTreeSet::new();
    for path in &manifest_paths {
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(doc) = raw.parse::<DocumentMut>() {
                if doc.get("workspace").is_some() {
                    if let Some(parent) = path.parent() {
                        workspace_roots.insert(parent.to_path_buf());
                    }
                }
            }
        }
    }

    // Group (crate_name -> Vec<(major, manifest_path)>) by governing workspace root.
    let mut grouped: BTreeMap<PathBuf, BTreeMap<String, Vec<(u64, PathBuf)>>> = BTreeMap::new();
    // Group OpenZeppelin crates -> Vec<(minor, version_str, crate_name, manifest_path)> by workspace root.
    let mut oz_grouped: BTreeMap<PathBuf, Vec<(u64, String, String, PathBuf)>> = BTreeMap::new();

    for path in &manifest_paths {
        let ws_root = nearest_workspace_root(path, root, &workspace_roots);

        if let Ok(manifest) = toml_parser::parse_manifest(path) {
            for dep in &manifest.deps {
                if !PROTOCOL_COUPLED_CRATES.contains(&dep.name.as_str()) {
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
                let Some(ver) = parse_cargo_version(effective) else {
                    continue;
                };
                grouped
                    .entry(ws_root.clone())
                    .or_default()
                    .entry(dep.name.clone())
                    .or_default()
                    .push((ver.major, path.clone()));
            }
        }

        if let Ok(oz_manifest) = toml_parser::parse_manifest_for_crates(path, OZ_STELLAR_CRATES) {
            for dep in &oz_manifest.deps {
                let resolved = if ignore_lockfile {
                    None
                } else {
                    lockfile_index
                        .resolve_any_crate(&oz_manifest.path, &dep.name, &dep.version)
                        .map(|v| v.to_string())
                };
                let effective = resolved.as_deref().unwrap_or(&dep.version);
                let Some(ver) = parse_cargo_version(effective) else {
                    continue;
                };
                if ver.major == 0 {
                    oz_grouped.entry(ws_root.clone()).or_default().push((
                        ver.minor,
                        ver.to_string(),
                        dep.name.clone(),
                        path.clone(),
                    ));
                }
            }
        }
    }

    let mut diagnostics = Vec::new();

    // Transitive Cargo.lock duplicate-major check (e.g. soroban-sdk v30 + v25 in the same lockfile).
    if !ignore_lockfile {
        for dup in lockfile_index.duplicate_major_crates(&["soroban-sdk", "stellar-xdr"]) {
            let parts: Vec<String> = dup
                .versions_with_dependents
                .iter()
                .map(|(ver, deps)| {
                    if deps.is_empty() {
                        format!("v{ver}")
                    } else {
                        format!("v{ver} (used by: {})", deps.join(", "))
                    }
                })
                .collect();
            diagnostics.push(CheckDiagnostic {
                rule_id: "SOROBAN-004".to_string(),
                category: CheckCategory::WorkspaceSkew,
                severity: CheckSeverity::Error,
                path: dup.lockfile_path,
                title: format!("Duplicate `{}` majors resolved in `Cargo.lock`", dup.crate_name),
                message: format!(
                    "`Cargo.lock` resolves multiple majors of `{}`: {}. Mixing `{}` majors causes `Env`/`Val` trait-mismatch errors and WASM bloat.",
                    dup.crate_name,
                    parts.join("; "),
                    dup.crate_name
                ),
                remediation: "Upgrade transitive crates (such as OpenZeppelin Stellar Contracts) so all dependencies resolve to a single major version.".to_string(),
                fixable: false,
            });
        }
    }

    for (ws_root, crates) in grouped {
        let Some(sdk_entries) = crates.get("soroban-sdk") else {
            continue;
        };

        let sdk_majors: BTreeSet<u64> = sdk_entries.iter().map(|(m, _)| *m).collect();
        let report_path = if ws_root.join("Cargo.toml").exists() {
            ws_root.join("Cargo.toml")
        } else {
            sdk_entries[0].1.clone()
        };

        if sdk_majors.len() > 1 {
            let details: Vec<String> = sdk_entries
                .iter()
                .map(|(m, p)| format!("v{m} ({})", p.display()))
                .collect();
            diagnostics.push(CheckDiagnostic {
                rule_id: "SOROBAN-004".to_string(),
                category: CheckCategory::WorkspaceSkew,
                severity: CheckSeverity::Error,
                path: report_path.clone(),
                title: "Multiple `soroban-sdk` major versions in workspace".to_string(),
                message: format!(
                    "Workspace mixes incompatible `soroban-sdk` majors: {}.",
                    details.join(", ")
                ),
                remediation: "Align all workspace members on a single `soroban-sdk` major via `[workspace.dependencies]`.".to_string(),
                fixable: false,
            });
        }

        // Check companion crates against the primary (highest) soroban-sdk major.
        if let Some(&primary_sdk_major) = sdk_majors.iter().max() {
            for (crate_name, entries) in &crates {
                if crate_name == "soroban-sdk" {
                    continue;
                }
                for (major, manifest_path) in entries {
                    if *major != primary_sdk_major {
                        diagnostics.push(CheckDiagnostic {
                            rule_id: "SOROBAN-004".to_string(),
                            category: CheckCategory::WorkspaceSkew,
                            severity: CheckSeverity::Error,
                            path: manifest_path.clone(),
                            title: format!("`{crate_name}` major skew against `soroban-sdk`"),
                            message: format!(
                                "`{crate_name}` v{major} does not match workspace `soroban-sdk` v{primary_sdk_major}."
                            ),
                            remediation: format!(
                                "Align `{crate_name}` to major v{primary_sdk_major} so XDR/spec definitions match the contract SDK."
                            ),
                            fixable: false,
                        });
                    }
                }
            }
        }
    }

    // OpenZeppelin Stellar Contracts (v0.8 current) skew & EOL checks.
    for (ws_root, entries) in oz_grouped {
        let minors: BTreeSet<u64> = entries.iter().map(|(m, _, _, _)| *m).collect();
        let report_path = if ws_root.join("Cargo.toml").exists() {
            ws_root.join("Cargo.toml")
        } else {
            entries[0].3.clone()
        };

        if minors.len() > 1 {
            let details: Vec<String> = entries
                .iter()
                .map(|(_, ver, name, _)| format!("{name} v{ver}"))
                .collect();
            diagnostics.push(CheckDiagnostic {
                rule_id: "SOROBAN-010".to_string(),
                category: CheckCategory::WorkspaceSkew,
                severity: CheckSeverity::Error,
                path: report_path,
                title: "OpenZeppelin Stellar Contracts minor-version skew".to_string(),
                message: format!(
                    "Workspace mixes incompatible OpenZeppelin Stellar Contracts versions: {}.",
                    details.join(", ")
                ),
                remediation: format!(
                    "Align all OpenZeppelin crates (`stellar-tokens`, `stellar-access`, `stellar-contract-utils`, `stellar-macros`) on `0.{OZ_CURRENT_MINOR}.x`."
                ),
                fixable: false,
            });
            continue;
        }

        for (minor, ver, name, manifest_path) in entries {
            if minor < 6 {
                diagnostics.push(CheckDiagnostic {
                    rule_id: "SOROBAN-010".to_string(),
                    category: CheckCategory::WorkspaceSkew,
                    severity: CheckSeverity::Error,
                    path: manifest_path,
                    title: format!("End-of-life OpenZeppelin crate `{name}` v{ver}"),
                    message: format!(
                        "`{name}` v{ver} is on an EOL `0.{minor}.x` line and targets older Stellar protocols."
                    ),
                    remediation: format!("Upgrade `{name}` to `0.{OZ_CURRENT_MINOR}.x`."),
                    fixable: false,
                });
            } else if minor < OZ_CURRENT_MINOR {
                diagnostics.push(CheckDiagnostic {
                    rule_id: "SOROBAN-010".to_string(),
                    category: CheckCategory::WorkspaceSkew,
                    severity: CheckSeverity::Warning,
                    path: manifest_path,
                    title: format!("Outdated OpenZeppelin crate `{name}` v{ver}"),
                    message: format!(
                        "`{name}` v{ver} is behind the current OpenZeppelin Stellar Contracts `0.{OZ_CURRENT_MINOR}.x` release."
                    ),
                    remediation: format!("Upgrade `{name}` to `0.{OZ_CURRENT_MINOR}.x`."),
                    fixable: false,
                });
            }
        }
    }

    Ok(diagnostics)
}

fn nearest_workspace_root(
    manifest_path: &Path,
    scan_root: &Path,
    workspace_roots: &BTreeSet<PathBuf>,
) -> PathBuf {
    let mut dir = manifest_path.parent();
    while let Some(d) = dir {
        if workspace_roots.contains(d) {
            return d.to_path_buf();
        }
        if d == scan_root {
            break;
        }
        dir = d.parent();
        if let Some(next) = dir {
            if !next.starts_with(scan_root) {
                break;
            }
        }
    }
    scan_root.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_detects_multi_major_soroban_sdk_and_companion_skew() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("contracts/a")).unwrap();
        std::fs::create_dir_all(dir.path().join("contracts/b")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"contracts/a\", \"contracts/b\"]\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("contracts/a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"30.0.0\"\nsoroban-spec = \"22.0.0\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("contracts/b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"22.0.11\"\n",
        )
        .unwrap();

        let diags = check_workspace_skew(dir.path(), &[], true).unwrap();
        assert_eq!(diags.len(), 2);
        assert!(diags.iter().all(|d| d.rule_id == "SOROBAN-004"));
    }

    #[test]
    fn test_aligned_workspace_has_no_skew() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"30.0.0\"\nsoroban-spec = \"30.0.0\"\n",
        )
        .unwrap();

        let diags = check_workspace_skew(dir.path(), &[], true).unwrap();
        assert!(diags.is_empty());
    }

    #[test]
    fn test_lockfile_duplicate_sdk_emits_soroban_004_with_culprit() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"vault\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"30.0.0\"\nstellar-tokens = \"0.6.0\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            r#"
version = 4

[[package]]
name = "vault"
version = "0.1.0"
dependencies = ["soroban-sdk 30.0.0", "stellar-tokens"]

[[package]]
name = "stellar-tokens"
version = "0.6.0"
dependencies = ["soroban-sdk 25.3.0"]

[[package]]
name = "soroban-sdk"
version = "30.0.0"

[[package]]
name = "soroban-sdk"
version = "25.3.0"
"#,
        )
        .unwrap();

        let diags = check_workspace_skew(dir.path(), &[], false).unwrap();
        let dup = diags
            .iter()
            .find(|d| d.rule_id == "SOROBAN-004")
            .expect("expected SOROBAN-004");
        assert!(dup.message.contains("stellar-tokens 0.6.0"));
        assert!(diags.iter().any(|d| d.rule_id == "SOROBAN-010"));
    }

    #[test]
    fn test_openzeppelin_eol_skew_and_clean_v08() {
        // 1. EOL < 0.6 -> Error
        let dir_eol = TempDir::new().unwrap();
        std::fs::write(
            dir_eol.path().join("Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nstellar-tokens = \"0.5.1\"\n",
        )
        .unwrap();
        let diags_eol = check_workspace_skew(dir_eol.path(), &[], true).unwrap();
        assert_eq!(diags_eol.len(), 1);
        assert_eq!(diags_eol[0].rule_id, "SOROBAN-010");
        assert_eq!(diags_eol[0].severity, CheckSeverity::Error);

        // 2. Minor skew (0.8 + 0.6) -> Error
        let dir_skew = TempDir::new().unwrap();
        std::fs::write(
            dir_skew.path().join("Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nstellar-tokens = \"0.8.0\"\nstellar-access = \"0.6.0\"\n",
        )
        .unwrap();
        let diags_skew = check_workspace_skew(dir_skew.path(), &[], true).unwrap();
        assert_eq!(diags_skew.len(), 1);
        assert_eq!(diags_skew[0].rule_id, "SOROBAN-010");
        assert_eq!(diags_skew[0].severity, CheckSeverity::Error);

        // 3. Clean 0.8.x -> no diagnostics
        let dir_clean = TempDir::new().unwrap();
        std::fs::write(
            dir_clean.path().join("Cargo.toml"),
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nstellar-tokens = \"0.8.0\"\nstellar-access = \"0.8.1\"\n",
        )
        .unwrap();
        let diags_clean = check_workspace_skew(dir_clean.path(), &[], true).unwrap();
        assert!(diags_clean.is_empty());
    }
}
