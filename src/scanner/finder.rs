//! Recursively finds all Cargo.toml files under a root directory,
//! respecting common exclusions (target/, .git/, node_modules/).

use std::path::{Path, PathBuf};

use anyhow::Result;
use walkdir::WalkDir;

/// Find all Cargo.toml files under `root`, skipping build artefacts.
pub fn find_manifests(root: &Path) -> Result<Vec<PathBuf>> {
    let mut manifests = Vec::new();

    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !is_excluded(e.path()))
    {
        let entry = entry?;
        if entry.file_type().is_file()
            && entry.file_name() == "Cargo.toml"
        {
            manifests.push(entry.path().to_path_buf());
        }
    }

    // Sort for deterministic output
    manifests.sort();
    Ok(manifests)
}

fn is_excluded(path: &Path) -> bool {
    path.components().any(|c| {
        matches!(
            c.as_os_str().to_str().unwrap_or(""),
            "target" | ".git" | "node_modules" | ".cargo" | "vendor"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn create_file(dir: &Path, rel: &str) {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
    }

    #[test]
    fn test_finds_cargo_toml_recursively() {
        let dir = TempDir::new().unwrap();
        create_file(dir.path(), "Cargo.toml");
        create_file(dir.path(), "contracts/foo/Cargo.toml");
        create_file(dir.path(), "contracts/bar/Cargo.toml");

        let found = find_manifests(dir.path()).unwrap();
        assert_eq!(found.len(), 3);
    }

    #[test]
    fn test_excludes_target_directory() {
        let dir = TempDir::new().unwrap();
        create_file(dir.path(), "Cargo.toml");
        create_file(dir.path(), "target/debug/build/foo/Cargo.toml");

        let found = find_manifests(dir.path()).unwrap();
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn test_excludes_git_directory() {
        let dir = TempDir::new().unwrap();
        create_file(dir.path(), "Cargo.toml");
        create_file(dir.path(), ".git/something/Cargo.toml");

        let found = find_manifests(dir.path()).unwrap();
        assert_eq!(found.len(), 1);
    }
}
