//! Per-repository `.driftwatch.toml` configuration loader.
//!
//! Allows teams to suppress specific rules (e.g. `SOROBAN-007`), ignore
//! specific crates, or exclude directories without passing repeated CLI flags.

use std::path::Path;

use anyhow::{Context, Result};
use toml_edit::DocumentMut;

/// Configuration loaded from `<root>/.driftwatch.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DriftwatchConfig {
    /// Directory names to exclude from scanning.
    pub exclude: Vec<String>,
    /// Doctor rule IDs to suppress (e.g. `"SOROBAN-007"`).
    pub ignore_rules: Vec<String>,
    /// Crate names to ignore during SDK scanning.
    pub ignore_crates: Vec<String>,
}

impl DriftwatchConfig {
    /// Load `<root>/.driftwatch.toml` if present, or return `Default::default()`.
    pub fn load_from_root(root: &Path) -> Result<Self> {
        let path = root.join(".driftwatch.toml");
        if !path.is_file() {
            return Ok(Self::default());
        }

        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let doc: DocumentMut = raw
            .parse()
            .with_context(|| format!("parsing {}", path.display()))?;

        Ok(Self {
            exclude: read_string_array(&doc, "exclude"),
            ignore_rules: read_string_array(&doc, "ignore_rules"),
            ignore_crates: read_string_array(&doc, "ignore_crates"),
        })
    }
}

fn read_string_array(doc: &DocumentMut, key: &str) -> Vec<String> {
    doc.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_missing_config_returns_default() {
        let dir = TempDir::new().unwrap();
        let cfg = DriftwatchConfig::load_from_root(dir.path()).unwrap();
        assert_eq!(cfg, DriftwatchConfig::default());
    }

    #[test]
    fn test_parses_valid_config() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join(".driftwatch.toml"),
            r#"
exclude = ["examples", "fixtures"]
ignore_rules = ["SOROBAN-007"]
ignore_crates = ["stellar-xdr"]
"#,
        )
        .unwrap();

        let cfg = DriftwatchConfig::load_from_root(dir.path()).unwrap();
        assert_eq!(cfg.exclude, vec!["examples", "fixtures"]);
        assert_eq!(cfg.ignore_rules, vec!["SOROBAN-007"]);
        assert_eq!(cfg.ignore_crates, vec!["stellar-xdr"]);
    }

    #[test]
    fn test_invalid_toml_returns_error() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join(".driftwatch.toml"), "exclude = [").unwrap();
        assert!(DriftwatchConfig::load_from_root(dir.path()).is_err());
    }
}
