//! Cargo.lock parser and index for resolving exact locked crate versions.
//!
//! When a `Cargo.toml` specifies a broad requirement like `"22"` or `"^22.0.0"`,
//! the actual compiled version is recorded in `Cargo.lock`. Resolving against
//! the nearest ancestor `Cargo.lock` eliminates false positives when the lockfile
//! already pins a patched release (e.g. `22.0.11`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use semver::Version;
use toml_edit::DocumentMut;

use crate::db::matches_version_req;
use crate::db::versions::TRACKED_CRATES;
use crate::scanner::finder;

/// A single `[[package]]` entry parsed from `Cargo.lock`.
#[derive(Debug, Clone)]
pub struct LockedPackage {
    pub name: String,
    pub version: Version,
    /// Raw `dependencies` strings from `Cargo.lock` (e.g. `"soroban-sdk 25.3.0"` or `"soroban-sdk"`).
    pub dependencies: Vec<String>,
}

/// A crate resolved to 2+ distinct major versions in the same `Cargo.lock`.
#[derive(Debug, Clone)]
pub struct DuplicateCrateMajor {
    pub lockfile_path: PathBuf,
    pub crate_name: String,
    /// Each distinct version found, paired with the packages depending on it.
    pub versions_with_dependents: Vec<(Version, Vec<String>)>,
}

/// Parsed tracked-crate versions from all `Cargo.lock` files under a scan root.
#[derive(Debug, Default)]
pub struct LockfileIndex {
    root: PathBuf,
    /// Map from lockfile directory -> (crate_name -> locked versions).
    by_dir: HashMap<PathBuf, HashMap<String, Vec<Version>>>,
    /// Map from lockfile directory -> all `[[package]]` entries in that `Cargo.lock`.
    lockfile_entries: HashMap<PathBuf, Vec<LockedPackage>>,
}

impl LockfileIndex {
    /// Discover and parse all `Cargo.lock` files under `root`.
    pub fn from_root(root: &Path, extra_excludes: &[String]) -> Self {
        let mut by_dir = HashMap::new();
        let mut lockfile_entries = HashMap::new();
        if let Ok(lockfiles) = finder::find_lockfiles(root, extra_excludes) {
            for lock_path in lockfiles {
                if let Some(parent) = lock_path.parent() {
                    if let Ok(entries) = parse_lockfile_packages(&lock_path) {
                        let mut tracked: HashMap<String, Vec<Version>> = HashMap::new();
                        for pkg in &entries {
                            if TRACKED_CRATES.contains(&pkg.name.as_str()) {
                                tracked
                                    .entry(pkg.name.clone())
                                    .or_default()
                                    .push(pkg.version.clone());
                            }
                        }
                        by_dir.insert(parent.to_path_buf(), tracked);
                        lockfile_entries.insert(parent.to_path_buf(), entries);
                    }
                }
            }
        }
        Self {
            root: root.to_path_buf(),
            by_dir,
            lockfile_entries,
        }
    }

    /// Resolve `crate_name` matching `req_str` using the nearest ancestor `Cargo.lock`
    /// within `self.root` for `manifest_path`. Returns the highest matching version.
    pub fn resolve(
        &self,
        manifest_path: &Path,
        crate_name: &str,
        req_str: &str,
    ) -> Option<Version> {
        let mut dir = manifest_path.parent()?;
        loop {
            if let Some(pkgs) = self.by_dir.get(dir) {
                if let Some(versions) = pkgs.get(crate_name) {
                    let best = versions
                        .iter()
                        .filter(|v| matches_version_req(req_str, v))
                        .max()
                        .cloned();
                    if best.is_some() {
                        return best;
                    }
                }
            }
            if dir == self.root {
                break;
            }
            dir = dir.parent()?;
            if !dir.starts_with(&self.root) {
                break;
            }
        }
        None
    }

    /// Resolve any crate (including non-`TRACKED_CRATES` like OpenZeppelin crates)
    /// matching `req_str` using the nearest ancestor `Cargo.lock`.
    pub fn resolve_any_crate(
        &self,
        manifest_path: &Path,
        crate_name: &str,
        req_str: &str,
    ) -> Option<Version> {
        let mut dir = manifest_path.parent()?;
        loop {
            if let Some(entries) = self.lockfile_entries.get(dir) {
                let best = entries
                    .iter()
                    .filter(|p| p.name == crate_name && matches_version_req(req_str, &p.version))
                    .map(|p| &p.version)
                    .max()
                    .cloned();
                if best.is_some() {
                    return best;
                }
            }
            if dir == self.root {
                break;
            }
            dir = dir.parent()?;
            if !dir.starts_with(&self.root) {
                break;
            }
        }
        None
    }

    /// Find crates in `crate_names` that resolve to 2+ distinct major versions
    /// within the same `Cargo.lock`, along with the packages depending on each version.
    pub fn duplicate_major_crates(&self, crate_names: &[&str]) -> Vec<DuplicateCrateMajor> {
        let mut results = Vec::new();
        let mut dirs: Vec<&PathBuf> = self.lockfile_entries.keys().collect();
        dirs.sort();

        for dir in dirs {
            let entries = &self.lockfile_entries[dir];
            for &crate_name in crate_names {
                let mut versions: BTreeSet<Version> = BTreeSet::new();
                for pkg in entries {
                    if pkg.name == crate_name {
                        versions.insert(pkg.version.clone());
                    }
                }
                let majors: BTreeSet<u64> = versions.iter().map(|v| v.major).collect();
                if majors.len() < 2 {
                    continue;
                }

                let mut by_ver: BTreeMap<Version, Vec<String>> = versions
                    .iter()
                    .map(|v| (v.clone(), Vec::new()))
                    .collect();

                for pkg in entries {
                    for dep_spec in &pkg.dependencies {
                        let mut parts = dep_spec.split_whitespace();
                        let Some(dep_name) = parts.next() else {
                            continue;
                        };
                        if dep_name != crate_name {
                            continue;
                        }
                        if let Some(dep_ver_str) = parts.next() {
                            if let Ok(dep_ver) = Version::parse(dep_ver_str) {
                                if let Some(list) = by_ver.get_mut(&dep_ver) {
                                    list.push(format!("{} {}", pkg.name, pkg.version));
                                }
                            }
                        } else if versions.len() == 1 {
                            if let Some(only_ver) = versions.iter().next() {
                                if let Some(list) = by_ver.get_mut(only_ver) {
                                    list.push(format!("{} {}", pkg.name, pkg.version));
                                }
                            }
                        }
                    }
                }

                results.push(DuplicateCrateMajor {
                    lockfile_path: dir.join("Cargo.lock"),
                    crate_name: crate_name.to_string(),
                    versions_with_dependents: by_ver.into_iter().collect(),
                });
            }
        }

        results
    }
}

/// Parse all `[[package]]` entries (including `dependencies`) from a `Cargo.lock` file.
pub fn parse_lockfile_packages(path: &Path) -> anyhow::Result<Vec<LockedPackage>> {
    let content = std::fs::read_to_string(path)?;
    parse_lockfile_packages_str(&content)
}

fn parse_lockfile_packages_str(content: &str) -> anyhow::Result<Vec<LockedPackage>> {
    let doc: DocumentMut = content.parse()?;
    let mut entries = Vec::new();

    if let Some(packages) = doc.get("package").and_then(|p| p.as_array_of_tables()) {
        for pkg in packages.iter() {
            let Some(name) = pkg.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(ver_str) = pkg.get("version").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(version) = Version::parse(ver_str) else {
                continue;
            };
            let dependencies = pkg
                .get("dependencies")
                .and_then(|d| d.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();

            entries.push(LockedPackage {
                name: name.to_string(),
                version,
                dependencies,
            });
        }
    }

    Ok(entries)
}

/// Parse a `Cargo.lock` file and return tracked crate versions keyed by crate name.
pub fn parse_lockfile(path: &Path) -> anyhow::Result<HashMap<String, Vec<Version>>> {
    let content = std::fs::read_to_string(path)?;
    parse_lockfile_str(&content)
}

fn parse_lockfile_str(content: &str) -> anyhow::Result<HashMap<String, Vec<Version>>> {
    let entries = parse_lockfile_packages_str(content)?;
    let mut map: HashMap<String, Vec<Version>> = HashMap::new();
    for pkg in entries {
        if TRACKED_CRATES.contains(&pkg.name.as_str()) {
            map.entry(pkg.name).or_default().push(pkg.version);
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_parse_lockfile_extracts_tracked_crates() {
        let lock = r#"
# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "serde"
version = "1.0.210"

[[package]]
name = "soroban-sdk"
version = "22.0.11"

[[package]]
name = "soroban-spec"
version = "22.0.0"
"#;
        let parsed = parse_lockfile_str(lock).unwrap();
        assert!(!parsed.contains_key("serde"));
        assert_eq!(
            parsed.get("soroban-sdk").unwrap(),
            &vec![Version::new(22, 0, 11)]
        );
        assert_eq!(
            parsed.get("soroban-spec").unwrap(),
            &vec![Version::new(22, 0, 0)]
        );
    }

    #[test]
    fn test_resolve_uses_nearest_ancestor_lockfile() {
        let dir = TempDir::new().unwrap();
        let manifest = dir.path().join("contracts/token/Cargo.toml");
        fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        fs::write(&manifest, "").unwrap();
        fs::write(
            dir.path().join("Cargo.lock"),
            r#"
version = 3

[[package]]
name = "soroban-sdk"
version = "22.0.11"
"#,
        )
        .unwrap();

        let index = LockfileIndex::from_root(dir.path(), &[]);
        let resolved = index.resolve(&manifest, "soroban-sdk", "22");
        assert_eq!(resolved, Some(Version::new(22, 0, 11)));
    }

    #[test]
    fn test_duplicate_major_crates_identifies_culprit_dependents() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("Cargo.lock"),
            r#"
version = 4

[[package]]
name = "vault"
version = "0.1.0"
dependencies = [
  "soroban-sdk 30.0.0",
]

[[package]]
name = "stellar-tokens"
version = "0.6.0"
dependencies = [
  "soroban-sdk 25.3.0",
]

[[package]]
name = "soroban-sdk"
version = "30.0.0"

[[package]]
name = "soroban-sdk"
version = "25.3.0"
"#,
        )
        .unwrap();

        let index = LockfileIndex::from_root(dir.path(), &[]);
        let dups = index.duplicate_major_crates(&["soroban-sdk", "stellar-xdr"]);
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].crate_name, "soroban-sdk");
        assert_eq!(dups[0].versions_with_dependents.len(), 2);
        assert_eq!(dups[0].versions_with_dependents[0].0, Version::new(25, 3, 0));
        assert_eq!(
            dups[0].versions_with_dependents[0].1,
            vec!["stellar-tokens 0.6.0"]
        );
        assert_eq!(dups[0].versions_with_dependents[1].0, Version::new(30, 0, 0));
        assert_eq!(
            dups[0].versions_with_dependents[1].1,
            vec!["vault 0.1.0"]
        );
    }
}
