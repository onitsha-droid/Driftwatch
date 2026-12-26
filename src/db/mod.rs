pub mod cves;
pub mod overlay;
pub mod versions;

use semver::{Version, VersionReq};

/// Parse a Cargo dependency version requirement string into a representative `semver::Version`.
///
/// Handles exact versions (`"22.0.5"`), partial versions (`"22"`, `"22.0"`),
/// and operator prefixes (`"^22.0.5"`, `"~22.0.5"`, `"=22.0.5"`, `">=22.0.5, <23"`, `"^ 22.0.5"`).
pub fn parse_cargo_version(version_str: &str) -> Option<Version> {
    let trimmed = version_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = Version::parse(trimmed) {
        return Some(v);
    }
    let req = VersionReq::parse(trimmed).ok()?;
    let comp = req.comparators.first()?;
    Some(Version {
        major: comp.major,
        minor: comp.minor.unwrap_or(0),
        patch: comp.patch.unwrap_or(0),
        pre: comp.pre.clone(),
        build: semver::BuildMetadata::EMPTY,
    })
}

/// Return true if `version` satisfies the Cargo version requirement `version_str`.
pub fn matches_version_req(version_str: &str, version: &Version) -> bool {
    VersionReq::parse(version_str.trim())
        .map(|req| req.matches(version))
        .unwrap_or(false)
}
