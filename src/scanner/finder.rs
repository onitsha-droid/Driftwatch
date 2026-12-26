//! Recursively finds Cargo.toml and Cargo.lock files under a root directory,
//! respecting common exclusions (target/, .git/, node_modules/) and user-supplied exclusions.

use std::path::{Path, PathBuf};

use anyhow::Result;
use walkdir::WalkDir;

/// Find all Cargo.toml files under `root`, skipping build artefacts.
pub fn find_manifests(root: &Path) -> Result<Vec<PathBuf>> {
    find_manifests_with_excludes(root, &[])
}

/// Find all Cargo.toml files under `root`, skipping default and `extra_excludes` directories.
pub fn find_manifests_with_excludes(
    root: &Path,
    extra_excludes: &[String],
) -> Result<Vec<PathBuf>> {
    find_named_files(root, "Cargo.toml", extra_excludes)
}

/// Find all Cargo.lock files under `root`, skipping default and `extra_excludes` directories.
pub fn find_lockfiles(root: &Path, extra_excludes: &[String]) -> Result<Vec<PathBuf>> {
    find_named_files(root, "Cargo.lock", extra_excludes)
}

/// Find all `package.json` files under `root`, skipping default and `extra_excludes` directories.
pub fn find_package_jsons(root: &Path, extra_excludes: &[String]) -> Result<Vec<PathBuf>> {
    find_named_files(root, "package.json", extra_excludes)
}

fn find_named_files(
    root: &Path,
    file_name: &str,
    extra_excludes: &[String],
) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();

    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !is_excluded(e.path(), root, extra_excludes))
    {
        let entry = entry?;
        if entry.file_type().is_file() && entry.file_name() == file_name {
            files.push(entry.path().to_path_buf());
        }
    }

    // Sort for deterministic output
    files.sort();
    Ok(files)
}

fn is_excluded(path: &Path, root: &Path, extra_excludes: &[String]) -> bool {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components().any(|c| {
        let name = c.as_os_str().to_str().unwrap_or("");
        matches!(
            name,
            "target" | ".git" | "node_modules" | ".cargo" | "vendor"
        ) || extra_excludes.iter().any(|ex| ex == name)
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
        fs::write(
            &path,
            "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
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

    #[test]
    fn test_custom_excludes() {
        let dir = TempDir::new().unwrap();
        create_file(dir.path(), "Cargo.toml");
        create_file(dir.path(), "examples/demo/Cargo.toml");

        let found = find_manifests_with_excludes(dir.path(), &["examples".to_string()]).unwrap();
        assert_eq!(found.len(), 1);
    }
}
