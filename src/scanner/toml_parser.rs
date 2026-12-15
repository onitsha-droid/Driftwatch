//! Cargo.toml parser — extracts Stellar/Soroban dependency versions
//! from workspace and crate-level Cargo.toml files.
//!
//! Uses `toml_edit` which preserves comments, whitespace, and ordering
//! so that the fixer can write changes back without mangling the file.

use std::path::Path;

use anyhow::{Context, Result};
use toml_edit::DocumentMut;

use crate::db::versions::TRACKED_CRATES;

/// A single dependency entry found in a Cargo.toml.
#[derive(Debug, Clone)]
pub struct FoundDep {
    /// Crate name.
    pub name: String,
    /// Version string as written in Cargo.toml (may include ^, =, ~).
    pub version: String,
    /// True if this came from a `[workspace.dependencies]` table.
    pub is_workspace_dep: bool,
    /// Section it appeared in (`dependencies`, `dev-dependencies`, etc.)
    pub section: String,
}

/// All Stellar-related dependencies found in one Cargo.toml file.
#[derive(Debug)]
pub struct ParsedManifest {
    pub path: std::path::PathBuf,
    pub deps: Vec<FoundDep>,
    /// The raw parsed document, retained for the fixer to mutate in place.
    pub doc: DocumentMut,
}

/// Parse a single Cargo.toml file and return all tracked Stellar dependencies.
pub fn parse_manifest(path: &Path) -> Result<ParsedManifest> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;

    let doc: DocumentMut = content
        .parse()
        .with_context(|| format!("parsing TOML in {}", path.display()))?;

    let mut deps = Vec::new();

    // Sections that can hold dependencies
    let dep_sections = [
        "dependencies",
        "dev-dependencies",
        "build-dependencies",
        "workspace.dependencies",
    ];

    for section_key in &dep_sections {
        let is_workspace = section_key.starts_with("workspace.");
        // Navigate nested keys: "workspace.dependencies" → doc["workspace"]["dependencies"]
        let table = if is_workspace {
            doc.get("workspace").and_then(|w| w.get("dependencies"))
        } else {
            doc.get(section_key)
        };

        let Some(table) = table else { continue };
        let Some(table) = table.as_table_like() else { continue };

        for (name, value) in table.iter() {
            if !TRACKED_CRATES.contains(&name) {
                continue;
            }
            let version = extract_version(value);
            let Some(version) = version else { continue };
            deps.push(FoundDep {
                name: name.to_string(),
                version,
                is_workspace_dep: is_workspace,
                section: section_key.to_string(),
            });
        }
    }

    Ok(ParsedManifest {
        path: path.to_path_buf(),
        deps,
        doc,
    })
}

/// Extract the version string from a dependency value which may be:
///   - A string: `soroban-sdk = "22.0.0"`
///   - An inline table: `soroban-sdk = { version = "22.0.0", features = [...] }`
///   - A workspace reference: `soroban-sdk = { workspace = true }` → skip
fn extract_version(value: &toml_edit::Item) -> Option<String> {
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
        assert_eq!(manifest.deps[0].version, "22.0.5");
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
}
