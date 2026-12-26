//! SARIF 2.1.0 serializer for GitHub Code Scanning and security dashboards.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::checks::DoctorReport;
use crate::db::versions::VersionIssue;
use crate::scanner::Finding;

const SARIF_SCHEMA: &str =
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json";
const INFO_URI: &str = "https://github.com/onitsha-droid/Driftwatch";

#[derive(Serialize)]
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Serialize)]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Serialize)]
struct SarifDriver<'a> {
    name: &'static str,
    version: &'a str,
    #[serde(rename = "informationUri")]
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
struct SarifRule {
    id: String,
    name: String,
    #[serde(rename = "shortDescription")]
    short_description: SarifMessage,
    #[serde(rename = "helpUri", skip_serializing_if = "Option::is_none")]
    help_uri: Option<String>,
}

#[derive(Serialize)]
struct SarifResult {
    #[serde(rename = "ruleId")]
    rule_id: String,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: SarifArtifactLocation,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

/// Convert scan findings into a SARIF 2.1.0 JSON string.
pub fn to_sarif_json(findings: &[Finding]) -> String {
    let mut rules_map: BTreeMap<String, SarifRule> = BTreeMap::new();
    let mut results = Vec::with_capacity(findings.len());
    append_sdk_findings(findings, &mut rules_map, &mut results);
    serialize_sarif(rules_map, results)
}

/// Convert a full `DoctorReport` (SDK findings + Stellar-native diagnostics)
/// into a SARIF 2.1.0 JSON string.
pub fn doctor_to_sarif_json(report: &DoctorReport) -> String {
    let mut rules_map: BTreeMap<String, SarifRule> = BTreeMap::new();
    let mut results = Vec::with_capacity(report.sdk_findings.len() + report.diagnostics.len());

    append_sdk_findings(&report.sdk_findings, &mut rules_map, &mut results);

    for d in &report.diagnostics {
        rules_map
            .entry(d.rule_id.clone())
            .or_insert_with(|| SarifRule {
                id: d.rule_id.clone(),
                name: d.title.clone(),
                short_description: SarifMessage {
                    text: d.title.clone(),
                },
                help_uri: Some(INFO_URI.to_string()),
            });

        results.push(SarifResult {
            rule_id: d.rule_id.clone(),
            level: d.severity.sarif_level(),
            message: SarifMessage {
                text: format!("{} Remediation: {}", d.message, d.remediation),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: d.path.to_string_lossy().replace('\\', "/"),
                    },
                },
            }],
        });
    }

    serialize_sarif(rules_map, results)
}

fn append_sdk_findings(
    findings: &[Finding],
    rules_map: &mut BTreeMap<String, SarifRule>,
    results: &mut Vec<SarifResult>,
) {

    for f in findings {
        let (rule_id, level, short_desc, help_uri) = match &f.issue {
            VersionIssue::KnownVulnerable { .. } => {
                if let Some(cve) = f.cves.first() {
                    (
                        cve.id.to_string(),
                        "error",
                        format!("{} ({}): {}", cve.id, cve.severity.label(), cve.description),
                        Some(cve.advisory_url.to_string()),
                    )
                } else if let Some(cve) = f.custom_cves.first() {
                    (
                        cve.id.clone(),
                        "error",
                        format!("{} ({}): {}", cve.id, cve.severity.label(), cve.description),
                        Some(cve.advisory_url.clone()),
                    )
                } else {
                    let min_safe = f.min_safe_version().unwrap_or("latest");
                    (
                        "driftwatch/known-vulnerable".to_string(),
                        "error",
                        format!(
                            "Known vulnerability in {}; upgrade to {min_safe}",
                            f.crate_name
                        ),
                        Some(INFO_URI.to_string()),
                    )
                }
            }
            VersionIssue::EndOfLife => (
                "driftwatch/end-of-life".to_string(),
                "warning",
                "End-of-life Stellar/Soroban SDK version with no security fixes".to_string(),
                Some(INFO_URI.to_string()),
            ),
            VersionIssue::SecurityOnly => (
                "driftwatch/security-only".to_string(),
                "note",
                "Security-only support track Stellar/Soroban SDK version".to_string(),
                Some(INFO_URI.to_string()),
            ),
            VersionIssue::None => continue,
        };

        rules_map
            .entry(rule_id.clone())
            .or_insert_with(|| SarifRule {
                id: rule_id.clone(),
                name: rule_id.clone(),
                short_description: SarifMessage { text: short_desc },
                help_uri,
            });

        let version_info = match &f.resolved_version {
            Some(resolved) => format!(
                "{} (resolved to {resolved} in Cargo.lock)",
                f.current_version
            ),
            None => f.current_version.clone(),
        };
        let rec_info = match &f.recommended_version {
            Some(rec) => format!(" Recommended upgrade: {rec}."),
            None => String::new(),
        };

        results.push(SarifResult {
            rule_id,
            level,
            message: SarifMessage {
                text: format!(
                    "{} {} in [{}].{}",
                    f.crate_name, version_info, f.section, rec_info
                ),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: f.manifest_path.to_string_lossy().replace('\\', "/"),
                    },
                },
            }],
        });
    }
}

fn serialize_sarif(
    rules_map: BTreeMap<String, SarifRule>,
    results: Vec<SarifResult>,
) -> String {
    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "driftwatch",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: INFO_URI,
                    rules: rules_map.into_values().collect(),
                },
            },
            results,
        }],
    };

    serde_json::to_string_pretty(&log).expect("SARIF serialization cannot fail")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use crate::db::cves::cves_for;
    use crate::scanner::DepSection;

    #[test]
    fn test_empty_findings_produces_valid_sarif() {
        let json = to_sarif_json(&[]);
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(val["version"], "2.1.0");
        assert_eq!(val["runs"][0]["tool"]["driver"]["name"], "driftwatch");
        assert!(val["runs"][0]["results"].as_array().unwrap().is_empty());
        assert!(val["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn test_sarif_deduplicates_rules_and_maps_levels() {
        let cves = cves_for("soroban-sdk", "22.0.5");
        let findings = vec![
            Finding {
                manifest_path: PathBuf::from("a/Cargo.toml"),
                crate_name: "soroban-sdk".into(),
                dep_key: "soroban-sdk".into(),
                section: DepSection::Dependencies,
                current_version: "22.0.5".into(),
                resolved_version: None,
                issue: VersionIssue::KnownVulnerable {
                    min_safe: "22.0.11",
                },
                cves: cves.clone(),
                custom_cves: vec![],
                custom_min_safe: None,
                recommended_version: Some("22.0.11".into()),
            },
            Finding {
                manifest_path: PathBuf::from("b/Cargo.toml"),
                crate_name: "soroban-sdk".into(),
                dep_key: "soroban-sdk".into(),
                section: DepSection::Dependencies,
                current_version: "22.0.4".into(),
                resolved_version: None,
                issue: VersionIssue::KnownVulnerable {
                    min_safe: "22.0.11",
                },
                cves,
                custom_cves: vec![],
                custom_min_safe: None,
                recommended_version: Some("22.0.11".into()),
            },
            Finding {
                manifest_path: PathBuf::from("c/Cargo.toml"),
                crate_name: "soroban-sdk".into(),
                dep_key: "soroban-sdk".into(),
                section: DepSection::Dependencies,
                current_version: "20.0.0".into(),
                resolved_version: None,
                issue: VersionIssue::EndOfLife,
                cves: vec![],
                custom_cves: vec![],
                custom_min_safe: None,
                recommended_version: Some("30.0.0".into()),
            },
        ];

        let json = to_sarif_json(&findings);
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        let rules = val["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        let results = val["runs"][0]["results"].as_array().unwrap();

        assert_eq!(rules.len(), 2, "CVE-2026-32322 should be deduplicated");
        assert_eq!(results.len(), 3);
        assert_eq!(results[0]["ruleId"], "CVE-2026-32322");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[2]["ruleId"], "driftwatch/end-of-life");
        assert_eq!(results[2]["level"], "warning");
    }

    #[test]
    fn test_doctor_sarif_includes_soroban_rules() {
        let report = DoctorReport {
            sdk_findings: vec![],
            diagnostics: vec![crate::checks::CheckDiagnostic {
                rule_id: "SOROBAN-001".into(),
                category: crate::checks::CheckCategory::SecurityHygiene,
                severity: crate::checks::CheckSeverity::Error,
                path: PathBuf::from("Cargo.toml"),
                title: "Missing overflow-checks".into(),
                message: "Integer overflow wraps in release builds.".into(),
                remediation: "Set overflow-checks = true.".into(),
                fixable: true,
            }],
        };

        let json = doctor_to_sarif_json(&report);
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(val["version"], "2.1.0");
        assert_eq!(val["runs"][0]["results"][0]["ruleId"], "SOROBAN-001");
        assert_eq!(val["runs"][0]["results"][0]["level"], "error");
    }
}
