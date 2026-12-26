//! Cargo.toml parser — extracts Stellar/Soroban dependency versions
//! from workspace and crate-level Cargo.toml files.
//!
//! Uses `toml_edit` which preserves comments, whitespace, and ordering
//! so that the fixer can write changes back without mangling the file.

use std::fmt;
use std::path::Path;

use anyhow::{Context, Result};
use toml_edit::{DocumentMut, Item};

use crate::db::versions::TRACKED_CRATES;

/// Which table/section a dependency was declared in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepSection {
    Dependencies,
    DevDependencies,
    BuildDependencies,
    WorkspaceDependencies,
    Target { target: String, kind: String },
}

impl fmt::Display for DepSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dependencies => write!(f, "dependencies"),
            Self::DevDependencies => write!(f, "dev-dependencies"),
            Self::BuildDependencies => write!(f, "build-dependencies"),
            Self::WorkspaceDependencies => write!(f, "workspace.dependencies"),
            Self::Target { target, kind } => write!(f, "target.{target}.{kind}"),
        }
    }
}

/// A single dependency entry found in a Cargo.toml.
#[derive(Debug, Clone)]
pub struct FoundDep {
    /// Actual crate name (resolved from `package = "..."` when renamed).
    pub name: String,
    /// Key as written in Cargo.toml (used by the fixer to locate the entry).
    pub dep_key: String,
    /// Version string as written in Cargo.toml (may include ^, =, ~).
    pub version: String,
    /// True if this came from a `[workspace.dependencies]` table.
    pub is_workspace_dep: bool,
    /// Section it appeared in (`dependencies`, `dev-dependencies`, etc.)
    pub section: DepSection,
}

/// All Stellar-related dependencies found in one Cargo.toml file.
#[derive(Debug)]
pub struct ParsedManifest {
    pub path: std::path::PathBuf,
    pub deps: Vec<FoundDep>,
}

/// Parse a single Cargo.toml file and return all tracked Stellar dependencies.
pub fn parse_manifest(path: &Path) -> Result<ParsedManifest> {
    parse_manifest_for_crates(path, TRACKED_CRATES)
}

/// Parse a single Cargo.toml file and return dependencies matching `crates`.
pub fn parse_manifest_for_crates(path: &Path, crates: &[&str]) -> Result<ParsedManifest> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;

    let doc: DocumentMut = content
        .parse()
        .with_context(|| format!("parsing TOML in {}", path.display()))?;

    let mut deps = Vec::new();

    // Top-level dependency sections
    let top_sections = [
        ("dependencies", DepSection::Dependencies),
        ("dev-dependencies", DepSection::DevDependencies),
        ("build-dependencies", DepSection::BuildDependencies),
    ];

    for (key, section) in top_sections {
        if let Some(table) = doc.get(key) {
            collect_from_table(table, section, false, crates, &mut deps);
        }
    }

    // [workspace.dependencies]
    if let Some(table) = doc.get("workspace").and_then(|w| w.get("dependencies")) {
        collect_from_table(
            table,
            DepSection::WorkspaceDependencies,
            true,
            crates,
            &mut deps,
        );
    }

    // [target.<cfg>.(dependencies|dev-dependencies|build-dependencies)]
    if let Some(target_table) = doc.get("target").and_then(|t| t.as_table_like()) {
        for (target_cfg, target_item) in target_table.iter() {
            let Some(cfg_table) = target_item.as_table_like() else {
                continue;
            };
            for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(dep_table) = cfg_table.get(kind) {
                    collect_from_table(
                        dep_table,
                        DepSection::Target {
                            target: target_cfg.to_string(),
                            kind: kind.to_string(),
                        },
                        false,
                        crates,
                        &mut deps,
                    );
                }
            }
        }
    }

    Ok(ParsedManifest {
        path: path.to_path_buf(),
        deps,
    })
}

fn collect_from_table(
    item: &Item,
    section: DepSection,
    is_workspace_dep: bool,
    crates: &[&str],
    out: &mut Vec<FoundDep>,
) {
    let Some(table) = item.as_table_like() else {
        return;
    };

    for (dep_key, value) in table.iter() {
        let real_name = extract_package_name(value).unwrap_or(dep_key);
        if !crates.contains(&real_name) {
            continue;
        }
        let Some(version) = extract_version(value) else {
            continue;
        };
        out.push(FoundDep {
            name: real_name.to_string(),
            dep_key: dep_key.to_string(),
            version,
            is_workspace_dep,
            section: section.clone(),
        });
    }
}

fn extract_package_name(value: &Item) -> Option<&str> {
    value
        .as_table_like()
        .and_then(|t| t.get("package"))
        .and_then(|p| p.as_str())
}

/// Extract the version string from a dependency value which may be:
///   - A string: `soroban-sdk = "22.0.0"`
///   - An inline table: `soroban-sdk = { version = "22.0.0", features = [...] }`
///   - A workspace reference: `soroban-sdk = { workspace = true }` → skip
fn extract_version(value: &Item) -> Option<String> {
    if let Some(s) = value.as_str() {
        return Some(s.to_string());
    }
    if let Some(t) = value.as_table_like() {
        // Skip workspace = true references; version lives in [workspace.dependencies]
        if t.get("workspace")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return None;
        }
        return t
            .get("version")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn temp_toml(content: &str) -> NamedTempFile {
        let mut f = NamedTempFile::with_suffix(".toml").unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f
    }

    #[test]
    fn test_simple_dep() {
        let f = temp_toml(
            r#"
[dependencies]
soroban-sdk = "22.0.5"
serde = "1"
"#,
        );
        let manifest = parse_manifest(f.path()).unwrap();
        assert_eq!(manifest.deps.len(), 1);
        assert_eq!(manifest.deps[0].name, "soroban-sdk");
        assert_eq!(manifest.deps[0].dep_key, "soroban-sdk");
        assert_eq!(manifest.deps[0].version, "22.0.5");
        assert_eq!(manifest.deps[0].section, DepSection::Dependencies);
    }

    #[test]
    fn test_inline_table_dep() {
        let f = temp_toml(
            r#"
[dependencies]
soroban-sdk = { version = "30.0.0", features = ["testutils"] }
"#,
        );
        let manifest = parse_manifest(f.path()).unwrap();
        assert_eq!(manifest.deps.len(), 1);
        assert_eq!(manifest.deps[0].version, "30.0.0");
    }

    #[test]
    fn test_workspace_dep_extracted() {
        let f = temp_toml(
            r#"
[workspace.dependencies]
soroban-sdk = { version = "22.0.10", features = ["testutils"] }
"#,
        );
        let manifest = parse_manifest(f.path()).unwrap();
        assert_eq!(manifest.deps.len(), 1);
        assert!(manifest.deps[0].is_workspace_dep);
        assert_eq!(manifest.deps[0].version, "22.0.10");
        assert_eq!(manifest.deps[0].section, DepSection::WorkspaceDependencies);
    }

    #[test]
    fn test_workspace_true_reference_skipped() {
        let f = temp_toml(
            r#"
[dependencies]
soroban-sdk = { workspace = true }
"#,
        );
        let manifest = parse_manifest(f.path()).unwrap();
        // workspace = true references have no version here; version is in [workspace.dependencies]
        assert!(manifest.deps.is_empty());
    }

    #[test]
    fn test_untracked_crate_ignored() {
        let f = temp_toml(
            r#"
[dependencies]
tokio = "1"
serde = "1"
"#,
        );
        let manifest = parse_manifest(f.path()).unwrap();
        assert!(manifest.deps.is_empty());
    }

    #[test]
    fn test_multiple_stellar_deps() {
        let f = temp_toml(
            r#"
[dependencies]
soroban-sdk = "22.0.5"
soroban-spec = "22.0.0"
"#,
        );
        let manifest = parse_manifest(f.path()).unwrap();
        assert_eq!(manifest.deps.len(), 2);
    }

    #[test]
    fn test_renamed_package_dep_extracted() {
        let f = temp_toml(
            r#"
[dependencies]
sdk = { package = "soroban-sdk", version = "22.0.5" }
"#,
        );
        let manifest = parse_manifest(f.path()).unwrap();
        assert_eq!(manifest.deps.len(), 1);
        assert_eq!(manifest.deps[0].name, "soroban-sdk");
        assert_eq!(manifest.deps[0].dep_key, "sdk");
        assert_eq!(manifest.deps[0].version, "22.0.5");
    }

    #[test]
    fn test_target_specific_dep_extracted() {
        let f = temp_toml(
            r#"
[target.'cfg(not(target_family = "wasm"))'.dependencies]
soroban-sdk = { version = "22.0.5", features = ["testutils"] }
"#,
        );
        let manifest = parse_manifest(f.path()).unwrap();
        assert_eq!(manifest.deps.len(), 1);
        assert_eq!(manifest.deps[0].name, "soroban-sdk");
        assert_eq!(
            manifest.deps[0].section,
            DepSection::Target {
                target: "cfg(not(target_family = \"wasm\"))".to_string(),
                kind: "dependencies".to_string(),
            }
        );
    }
}
