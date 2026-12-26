//! Full-stack JS/TS Stellar SDK checks on `package.json` files.
//!
//! - `SOROBAN-008`: Deprecated `soroban-client` or unscoped `stellar-sdk` npm package
//! - `SOROBAN-009`: `@stellar/stellar-sdk` on EOL or security-only major version

use std::path::Path;

use anyhow::Result;
use serde_json::Value;

use crate::checks::{CheckCategory, CheckDiagnostic, CheckSeverity};
use crate::db::versions::{js_sdk_status, VersionIssue};
use crate::scanner::finder;

/// Scan `package.json` files under `root` for deprecated or outdated JS/TS Stellar SDKs.
pub fn check_frontend_sdks(
    root: &Path,
    extra_excludes: &[String],
) -> Result<Vec<CheckDiagnostic>> {
    let pkg_paths = finder::find_package_jsons(root, extra_excludes)?;
    let mut diagnostics = Vec::new();

    for path in pkg_paths {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };

        for section in ["dependencies", "devDependencies"] {
            let Some(deps) = json.get(section).and_then(|v| v.as_object()) else {
                continue;
            };

            for legacy in ["soroban-client", "stellar-sdk"] {
                if let Some(ver) = deps.get(legacy).and_then(|v| v.as_str()) {
                    diagnostics.push(CheckDiagnostic {
                        rule_id: "SOROBAN-008".to_string(),
                        category: CheckCategory::FrontendSdk,
                        severity: CheckSeverity::Warning,
                        path: path.clone(),
                        title: format!("Deprecated npm package `{legacy}`"),
                        message: format!(
                            "`{legacy}` ({ver}) in `{section}` is deprecated and no longer receives protocol updates."
                        ),
                        remediation: "Migrate to `@stellar/stellar-sdk` v14.x.".to_string(),
                        fixable: false,
                    });
                }
            }

            if let Some(ver) = deps.get("@stellar/freighter-api").and_then(|v| v.as_str()) {
                diagnostics.push(CheckDiagnostic {
                    rule_id: "SOROBAN-008".to_string(),
                    category: CheckCategory::FrontendSdk,
                    severity: CheckSeverity::Warning,
                    path: path.clone(),
                    title: "Legacy `@stellar/freighter-api` dependency (Freighter → Varial)"
                        .to_string(),
                    message: format!(
                        "`@stellar/freighter-api` ({ver}) in `{section}` targets the legacy Freighter extension; Freighter has transitioned to Varial."
                    ),
                    remediation: "Migrate wallet integration to Varial / the updated Stellar Wallets Kit."
                        .to_string(),
                    fixable: false,
                });
            }

            if let Some(ver) = deps.get("@stellar/stellar-sdk").and_then(|v| v.as_str()) {
                if let Some((entry, issue)) = js_sdk_status(ver) {
                    match issue {
                        VersionIssue::EndOfLife => {
                            diagnostics.push(CheckDiagnostic {
                                rule_id: "SOROBAN-009".to_string(),
                                category: CheckCategory::FrontendSdk,
                                severity: CheckSeverity::Error,
                                path: path.clone(),
                                title: "End-of-life `@stellar/stellar-sdk` major version".to_string(),
                                message: format!(
                                    "`@stellar/stellar-sdk` ({ver}) in `{section}` targets EOL protocol {} (major v{}).",
                                    entry.protocol, entry.major
                                ),
                                remediation: "Upgrade `@stellar/stellar-sdk` to v14.x (or v13.x).".to_string(),
                                fixable: false,
                            });
                        }
                        VersionIssue::SecurityOnly => {
                            diagnostics.push(CheckDiagnostic {
                                rule_id: "SOROBAN-009".to_string(),
                                category: CheckCategory::FrontendSdk,
                                severity: CheckSeverity::Warning,
                                path: path.clone(),
                                title: "`@stellar/stellar-sdk` on security-only track".to_string(),
                                message: format!(
                                    "`@stellar/stellar-sdk` ({ver}) in `{section}` (major v{}, protocol {}) is on security-only support.",
                                    entry.major, entry.protocol
                                ),
                                remediation: "Plan upgrade of `@stellar/stellar-sdk` to v14.x.".to_string(),
                                fixable: false,
                            });
                        }
                        VersionIssue::None | VersionIssue::KnownVulnerable { .. } => {}
                    }
                }
            }
        }
    }

    Ok(diagnostics)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_detects_legacy_and_eol_js_sdks() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{
  "name": "dapp",
  "dependencies": {
    "soroban-client": "^1.0.0",
    "@stellar/stellar-sdk": "^11.2.0"
  }
}"#,
        )
        .unwrap();

        let diags = check_frontend_sdks(dir.path(), &[]).unwrap();
        assert_eq!(diags.len(), 2);
        assert!(diags.iter().any(|d| d.rule_id == "SOROBAN-008"));
        assert!(diags
            .iter()
            .any(|d| d.rule_id == "SOROBAN-009" && d.severity == CheckSeverity::Error));
    }

    #[test]
    fn test_current_js_sdk_produces_no_diagnostics() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{
  "name": "dapp",
  "dependencies": {
    "@stellar/stellar-sdk": "^14.0.0"
  }
}"#,
        )
        .unwrap();

        let diags = check_frontend_sdks(dir.path(), &[]).unwrap();
        assert!(diags.is_empty());
    }

    #[test]
    fn test_detects_legacy_freighter_api() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{
  "name": "dapp",
  "dependencies": {
    "@stellar/stellar-sdk": "^14.0.0",
    "@stellar/freighter-api": "^2.0.0"
  }
}"#,
        )
        .unwrap();

        let diags = check_frontend_sdks(dir.path(), &[]).unwrap();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].rule_id, "SOROBAN-008");
        assert!(diags[0].message.contains("Varial"));
    }
}
