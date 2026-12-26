//! Soroban contract security & WASM release profile hygiene checks.
//!
//! - `SOROBAN-001`: Missing `overflow-checks = true` in `[profile.release]`
//! - `SOROBAN-002`: Missing recommended Soroban WASM `[profile.release]` settings
//! - `SOROBAN-003`: `soroban-sdk` `testutils` feature enabled in non-dev dependencies

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use toml_edit::{DocumentMut, Item};

use crate::checks::{CheckCategory, CheckDiagnostic, CheckSeverity};
use crate::scanner::finder;

/// Run Soroban profile & `testutils` hygiene checks under `root`.
pub fn check_workspace_profiles(
    root: &Path,
    extra_excludes: &[String],
) -> Result<Vec<CheckDiagnostic>> {
    let manifest_paths = finder::find_manifests_with_excludes(root, extra_excludes)?;
    let mut parsed_docs: BTreeMap<PathBuf, DocumentMut> = BTreeMap::new();

    for path in &manifest_paths {
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(doc) = raw.parse::<DocumentMut>() {
                parsed_docs.insert(path.clone(), doc);
            }
        }
    }

    let mut diagnostics = Vec::new();
    let mut governing_roots: BTreeSet<PathBuf> = BTreeSet::new();
    let mut has_soroban_contracts = false;

    for (path, doc) in &parsed_docs {
        if is_soroban_contract_manifest(doc) {
            has_soroban_contracts = true;
            let gov = find_governing_manifest(path, root, &parsed_docs);
            governing_roots.insert(gov);
        }

        if has_non_dev_testutils(doc) {
            diagnostics.push(CheckDiagnostic {
                rule_id: "SOROBAN-003".to_string(),
                category: CheckCategory::SecurityHygiene,
                severity: CheckSeverity::Warning,
                path: path.clone(),
                title: "soroban-sdk `testutils` enabled outside [dev-dependencies]".to_string(),
                message: "`soroban-sdk` enables the `testutils` feature in `[dependencies]` or `[workspace.dependencies]`, which bloats WASM artefacts and ships test helpers.".to_string(),
                remediation: "Move `features = [\"testutils\"]` to `[dev-dependencies]` (or gate it behind an optional feature).".to_string(),
                fixable: false,
            });
        }
    }

    if !has_soroban_contracts {
        return Ok(diagnostics);
    }

    for gov_path in governing_roots {
        let Some(doc) = parsed_docs.get(&gov_path) else {
            continue;
        };
        check_release_profile(&gov_path, doc, &mut diagnostics);
    }

    Ok(diagnostics)
}

fn is_soroban_contract_manifest(doc: &DocumentMut) -> bool {
    let is_cdylib = doc
        .get("lib")
        .and_then(|l| l.as_table_like())
        .and_then(|t| t.get("crate-type"))
        .and_then(|ct| ct.as_array())
        .map(|arr| arr.iter().any(|v| v.as_str() == Some("cdylib")))
        .unwrap_or(false);

    if !is_cdylib {
        return false;
    }

    let in_deps = doc
        .get("dependencies")
        .and_then(|d| d.as_table_like())
        .map(table_declares_soroban_sdk)
        .unwrap_or(false);

    let in_target_deps = doc
        .get("target")
        .and_then(|t| t.as_table_like())
        .map(|targets| {
            targets.iter().any(|(_, cfg)| {
                cfg.as_table_like()
                    .and_then(|c| c.get("dependencies"))
                    .and_then(|d| d.as_table_like())
                    .map(table_declares_soroban_sdk)
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false);

    in_deps || in_target_deps
}

fn table_declares_soroban_sdk(table: &dyn toml_edit::TableLike) -> bool {
    table.iter().any(|(key, val)| {
        if key == "soroban-sdk" {
            return true;
        }
        val.as_table_like()
            .and_then(|t| t.get("package"))
            .and_then(|p| p.as_str())
            == Some("soroban-sdk")
    })
}

fn find_governing_manifest(
    manifest_path: &Path,
    root: &Path,
    parsed_docs: &BTreeMap<PathBuf, DocumentMut>,
) -> PathBuf {
    let mut dir = manifest_path.parent();
    while let Some(d) = dir {
        let candidate = d.join("Cargo.toml");
        if let Some(doc) = parsed_docs.get(&candidate) {
            if doc.get("workspace").is_some() {
                return candidate;
            }
        }
        if d == root {
            break;
        }
        dir = d.parent();
        if let Some(next) = dir {
            if !next.starts_with(root) {
                break;
            }
        }
    }
    manifest_path.to_path_buf()
}

fn has_non_dev_testutils(doc: &DocumentMut) -> bool {
    let check_table = |table: &dyn toml_edit::TableLike| -> bool {
        table.iter().any(|(key, item)| {
            let is_sdk = key == "soroban-sdk"
                || item
                    .as_table_like()
                    .and_then(|t| t.get("package"))
                    .and_then(|p| p.as_str())
                    == Some("soroban-sdk");
            if !is_sdk {
                return false;
            }
            let Some(t) = item.as_table_like() else {
                return false;
            };
            if t.get("optional").and_then(|v| v.as_bool()).unwrap_or(false) {
                return false;
            }
            t.get("features")
                .and_then(|f| f.as_array())
                .map(|arr| arr.iter().any(|v| v.as_str() == Some("testutils")))
                .unwrap_or(false)
        })
    };

    if doc
        .get("dependencies")
        .and_then(|d| d.as_table_like())
        .map(&check_table)
        .unwrap_or(false)
    {
        return true;
    }

    if doc
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|d| d.as_table_like())
        .map(&check_table)
        .unwrap_or(false)
    {
        return true;
    }

    false
}

fn check_release_profile(
    path: &Path,
    doc: &DocumentMut,
    diagnostics: &mut Vec<CheckDiagnostic>,
) {
    let release = doc
        .get("profile")
        .and_then(|p| p.as_table_like())
        .and_then(|p| p.get("release"))
        .and_then(|r| r.as_table_like());

    let overflow_ok = release
        .and_then(|r| r.get("overflow-checks"))
        .and_then(Item::as_bool)
        == Some(true);

    if !overflow_ok {
        diagnostics.push(CheckDiagnostic {
            rule_id: "SOROBAN-001".to_string(),
            category: CheckCategory::SecurityHygiene,
            severity: CheckSeverity::Error,
            path: path.to_path_buf(),
            title: "Missing `overflow-checks = true` in `[profile.release]`".to_string(),
            message: "Rust release builds wrap integer arithmetic silently unless `overflow-checks = true` is set, creating critical smart-contract arithmetic risks.".to_string(),
            remediation: "Add `overflow-checks = true` under `[profile.release]` (or run `driftwatch fix --hygiene`).".to_string(),
            fixable: true,
        });
    }

    let mut missing = Vec::new();
    match release {
        None => {
            missing.extend([
                "opt-level = \"z\"",
                "lto = true",
                "panic = \"abort\"",
                "strip = \"symbols\"",
                "debug = 0",
                "codegen-units = 1",
            ]);
        }
        Some(r) => {
            let opt_ok = r
                .get("opt-level")
                .and_then(|v| v.as_str())
                .map(|s| matches!(s, "z" | "s"))
                .unwrap_or(false);
            if !opt_ok {
                missing.push("opt-level = \"z\"");
            }

            let lto_ok = r
                .get("lto")
                .map(|v| {
                    v.as_bool() == Some(true)
                        || matches!(v.as_str(), Some("fat" | "thin" | "true"))
                })
                .unwrap_or(false);
            if !lto_ok {
                missing.push("lto = true");
            }

            if r.get("panic").and_then(|v| v.as_str()) != Some("abort") {
                missing.push("panic = \"abort\"");
            }

            let strip_ok = r
                .get("strip")
                .map(|v| {
                    v.as_bool() == Some(true)
                        || matches!(v.as_str(), Some("symbols" | "debuginfo"))
                })
                .unwrap_or(false);
            if !strip_ok {
                missing.push("strip = \"symbols\"");
            }

            let debug_ok = r
                .get("debug")
                .map(|v| v.as_integer() == Some(0) || v.as_bool() == Some(false))
                .unwrap_or(false);
            if !debug_ok {
                missing.push("debug = 0");
            }

            if r.get("codegen-units").and_then(|v| v.as_integer()) != Some(1) {
                missing.push("codegen-units = 1");
            }
        }
    }

    if !missing.is_empty() {
        diagnostics.push(CheckDiagnostic {
            rule_id: "SOROBAN-002".to_string(),
            category: CheckCategory::SecurityHygiene,
            severity: CheckSeverity::Warning,
            path: path.to_path_buf(),
            title: "Incomplete Soroban WASM `[profile.release]` configuration".to_string(),
            message: format!(
                "`[profile.release]` is missing recommended Soroban WASM settings: {}",
                missing.join(", ")
            ),
            remediation: "Set recommended WASM release profile keys (or run `driftwatch fix --hygiene`).".to_string(),
            fixable: true,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_detects_missing_release_profile_and_testutils_leak() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            r#"
[package]
name = "vault"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
soroban-sdk = { version = "30.0.0", features = ["testutils"] }
"#,
        )
        .unwrap();

        let diags = check_workspace_profiles(dir.path(), &[]).unwrap();
        let ids: Vec<&str> = diags.iter().map(|d| d.rule_id.as_str()).collect();
        assert!(ids.contains(&"SOROBAN-001"));
        assert!(ids.contains(&"SOROBAN-002"));
        assert!(ids.contains(&"SOROBAN-003"));
    }

    #[test]
    fn test_clean_contract_profile_produces_no_diagnostics() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            r#"
[package]
name = "vault"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
soroban-sdk = "30.0.0"

[dev-dependencies]
soroban-sdk = { version = "30.0.0", features = ["testutils"] }

[profile.release]
opt-level = "z"
overflow-checks = true
debug = 0
strip = "symbols"
debug-assertions = false
panic = "abort"
codegen-units = 1
lto = true
"#,
        )
        .unwrap();

        let diags = check_workspace_profiles(dir.path(), &[]).unwrap();
        assert!(diags.is_empty(), "expected no diagnostics, got: {diags:?}");
    }

    #[test]
    fn test_non_contract_crate_ignored_for_release_profile() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            r#"
[package]
name = "helper-lib"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = "1.0"
"#,
        )
        .unwrap();

        let diags = check_workspace_profiles(dir.path(), &[]).unwrap();
        assert!(diags.is_empty());
    }
}
