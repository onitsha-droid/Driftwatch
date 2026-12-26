//! Terminal reporter — formats scan findings as coloured, structured output,
//! JSON, or SARIF 2.1.0.

pub mod sarif;

use colored::Colorize;
use serde::Serialize;

use crate::checks::{CheckDiagnostic, CheckSeverity, DoctorReport};
use crate::db::versions::VersionIssue;
use crate::scanner::Finding;

/// Output format for `driftwatch scan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}

/// Minimum finding severity that triggers a non-zero exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    /// Exit non-zero for any finding (CVE -> 1, EOL/SecurityOnly -> 2).
    Any,
    /// Exit non-zero only for CVE (1) or EOL (2); ignore SecurityOnly.
    Eol,
    /// Exit non-zero only for CVE (1); ignore EOL and SecurityOnly.
    Cve,
}

// ── Terminal output ───────────────────────────────────────────────────────────

pub fn print_report(findings: &[Finding], json: bool) {
    let format = if json {
        OutputFormat::Json
    } else {
        OutputFormat::Text
    };
    print_report_with_format(findings, format);
}

pub fn print_report_with_format(findings: &[Finding], format: OutputFormat) {
    match format {
        OutputFormat::Json => {
            print_json(findings);
            return;
        }
        OutputFormat::Sarif => {
            println!("{}", sarif::to_sarif_json(findings));
            return;
        }
        OutputFormat::Text => {}
    }

    println!();
    println!("{}", "Driftwatch — Stellar SDK Drift Scanner".bold());
    println!("{}", "─".repeat(60));

    if findings.is_empty() {
        println!(
            "{}",
            "✓ No issues found. All Stellar SDKs are up to date."
                .green()
                .bold()
        );
        println!();
        return;
    }

    // Group by issue severity
    let cve_findings: Vec<_> = findings.iter().filter(|f| f.is_critical()).collect();
    let eol_findings: Vec<_> = findings
        .iter()
        .filter(|f| matches!(f.issue, VersionIssue::EndOfLife))
        .collect();
    let sec_findings: Vec<_> = findings
        .iter()
        .filter(|f| matches!(f.issue, VersionIssue::SecurityOnly))
        .collect();

    // CVE section
    if !cve_findings.is_empty() {
        println!();
        println!("{}", "⛔  Known Vulnerabilities (CVE)".red().bold());
        println!("{}", "─".repeat(60));
        for f in &cve_findings {
            print_finding(f);
        }
    }

    // End-of-life section
    if !eol_findings.is_empty() {
        println!();
        println!("{}", "🚫  End-of-Life".red().bold());
        println!("{}", "─".repeat(60));
        for f in &eol_findings {
            print_finding(f);
        }
    }

    // Security-only section
    if !sec_findings.is_empty() {
        println!();
        println!("{}", "⚠   Security-Only Support Track".yellow().bold());
        println!("{}", "─".repeat(60));
        for f in &sec_findings {
            print_finding(f);
        }
    }

    // Summary table
    println!();
    println!("{}", "Summary".bold());
    println!("{}", "─".repeat(60));
    println!(
        "  {}  {:40} {:12} {}",
        "severity".dimmed(),
        "file".dimmed(),
        "crate".dimmed(),
        "version".dimmed()
    );
    for f in findings {
        let severity_label = match &f.issue {
            VersionIssue::KnownVulnerable { .. } => "CVE     ".red().bold(),
            VersionIssue::EndOfLife => "EOL     ".red().bold(),
            VersionIssue::SecurityOnly => "SEC-ONLY".yellow().bold(),
            VersionIssue::None => "OK      ".green().bold(),
        };
        let version_display = f.resolved_version.as_deref().unwrap_or(&f.current_version);
        println!(
            "  {}  {:40} {:12} {}",
            severity_label,
            truncate(&f.manifest_path.to_string_lossy(), 40),
            f.crate_name,
            version_display
        );
    }

    println!();
    println!(
        "  {} finding(s): {} CVE, {} EOL, {} security-only",
        findings.len().to_string().bold(),
        cve_findings.len().to_string().red().bold(),
        eol_findings.len().to_string().red(),
        sec_findings.len().to_string().yellow()
    );

    // Fix hint
    if findings.iter().any(|f| f.recommended_version.is_some()) {
        println!();
        println!(
            "  {}  Run {} to apply recommended fixes automatically.",
            "→".cyan(),
            "driftwatch fix".cyan().bold()
        );
    }

    println!();
}

/// Render a unified `driftwatch doctor` report in text, JSON, or SARIF 2.1.0 format.
pub fn print_doctor_report(report: &DoctorReport, format: OutputFormat) {
    match format {
        OutputFormat::Json => {
            println!("{}", doctor_to_json_string(report));
            return;
        }
        OutputFormat::Sarif => {
            println!("{}", sarif::doctor_to_sarif_json(report));
            return;
        }
        OutputFormat::Text => {}
    }

    println!();
    println!("{}", "Driftwatch Doctor — Stellar Workspace Health".bold());
    println!("{}", "─".repeat(60));

    if report.is_clean() {
        println!(
            "{}",
            "✓ All checks passed. SDKs, toolchain, workspace alignment, and release hygiene look healthy."
                .green()
                .bold()
        );
        println!();
        return;
    }

    if !report.sdk_findings.is_empty() {
        print_report_with_format(&report.sdk_findings, OutputFormat::Text);
    }

    if !report.diagnostics.is_empty() {
        println!(
            "{}",
            "🩺  Stellar Alignment & Security Hygiene Diagnostics"
                .cyan()
                .bold()
        );
        println!("{}", "─".repeat(60));
        for d in &report.diagnostics {
            let sev = match d.severity {
                CheckSeverity::Error => format!("[{}]", d.severity.label()).red().bold(),
                CheckSeverity::Warning => format!("[{}]", d.severity.label()).yellow().bold(),
                CheckSeverity::Note => format!("[{}]", d.severity.label()).dimmed(),
            };
            println!();
            println!(
                "  {} {}  {}  ({})",
                sev,
                d.rule_id.bold(),
                d.title.bold(),
                d.category.label().dimmed()
            );
            println!("    file: {}", d.path.display().to_string().dimmed());
            println!("    {}", d.message);
            println!("    fix:  {}", d.remediation.green());
        }
        println!();
    }

    let err_count = report
        .diagnostics
        .iter()
        .filter(|d| d.severity == CheckSeverity::Error)
        .count();
    let warn_count = report
        .diagnostics
        .iter()
        .filter(|d| d.severity == CheckSeverity::Warning)
        .count();

    println!(
        "  Doctor summary: {} SDK finding(s), {} diagnostic error(s), {} warning(s)",
        report.sdk_findings.len().to_string().bold(),
        err_count.to_string().red().bold(),
        warn_count.to_string().yellow()
    );

    if report.diagnostics.iter().any(|d| d.fixable) {
        println!(
            "  {}  Run {} to auto-fix `[profile.release]` hygiene issues.",
            "→".cyan(),
            "driftwatch fix --hygiene".cyan().bold()
        );
    }
    println!();
}

fn print_finding(f: &Finding) {
    let path = f.manifest_path.to_string_lossy();
    let effective_version = f.resolved_version.as_deref().unwrap_or(&f.current_version);

    println!();
    println!("  {} {}", "→".bold(), path.dimmed());
    println!(
        "    crate:   {}  {}",
        f.crate_name.bold(),
        format!("v{}", f.current_version).yellow()
    );
    if let Some(ref resolved) = f.resolved_version {
        println!(
            "    resolved: {} {}",
            format!("v{resolved}").yellow(),
            "(Cargo.lock)".dimmed()
        );
    }

    match &f.issue {
        VersionIssue::KnownVulnerable { .. } => {
            let min_safe = f.min_safe_version().unwrap_or("latest");
            println!(
                "    issue:   {} (upgrade to {} or later)",
                "KNOWN VULNERABILITY".red().bold(),
                min_safe.green()
            );
        }
        VersionIssue::EndOfLife => {
            println!(
                "    issue:   {}",
                "END OF LIFE — no security fixes".red().bold()
            );
        }
        VersionIssue::SecurityOnly => {
            println!(
                "    issue:   {} — plan upgrade to avoid falling off support",
                "SECURITY-ONLY support track".yellow()
            );
        }
        VersionIssue::None => {}
    }

    for cve in &f.cves {
        println!(
            "    {}  {} [{}]",
            cve.id.red().bold(),
            cve.description,
            cve.severity.label().yellow()
        );
        println!("            {}", cve.advisory_url.dimmed());
        println!(
            "            Fixed in {} {}",
            cve.fixed_in_for(effective_version).green(),
            "(available on crates.io)".dimmed()
        );
    }
    for cve in &f.custom_cves {
        println!(
            "    {}  {} [{}]",
            cve.id.red().bold(),
            cve.description,
            cve.severity.label().yellow()
        );
        println!("            {}", cve.advisory_url.dimmed());
        println!(
            "            Fixed in {} {}",
            cve.fixed_in_for(effective_version).green(),
            "(from external DB)".dimmed()
        );
    }

    if let Some(ref rec) = f.recommended_version {
        println!(
            "    fix:     upgrade to {} {}",
            rec.green().bold(),
            "→ run `driftwatch fix`".dimmed()
        );
    }
}

// ── JSON output ───────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct JsonFinding<'a> {
    manifest: String,
    crate_name: &'a str,
    section: String,
    current_version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolved_version: Option<&'a str>,
    issue: &'static str,
    recommended_version: Option<&'a str>,
    cves: Vec<JsonCve<'a>>,
}

#[derive(Serialize)]
struct JsonCve<'a> {
    id: &'a str,
    severity: &'static str,
    description: &'a str,
    fixed_in: &'a str,
    advisory_url: &'a str,
}

pub fn print_json(findings: &[Finding]) {
    println!("{}", to_json_string(findings));
}

pub fn to_json_string(findings: &[Finding]) -> String {
    let json_findings = build_json_findings(findings);
    serde_json::to_string_pretty(&json_findings).unwrap()
}

#[derive(Serialize)]
struct JsonDoctorReport<'a> {
    sdk_findings: Vec<JsonFinding<'a>>,
    diagnostics: &'a [CheckDiagnostic],
}

pub fn doctor_to_json_string(report: &DoctorReport) -> String {
    let payload = JsonDoctorReport {
        sdk_findings: build_json_findings(&report.sdk_findings),
        diagnostics: &report.diagnostics,
    };
    serde_json::to_string_pretty(&payload).unwrap()
}

fn build_json_findings<'a>(findings: &'a [Finding]) -> Vec<JsonFinding<'a>> {
    findings
        .iter()
        .map(|f| {
            let effective = f.resolved_version.as_deref().unwrap_or(&f.current_version);
            JsonFinding {
                manifest: f.manifest_path.to_string_lossy().into_owned(),
                crate_name: &f.crate_name,
                section: f.section.to_string(),
                current_version: &f.current_version,
                resolved_version: f.resolved_version.as_deref(),
                issue: match &f.issue {
                    VersionIssue::KnownVulnerable { .. } => "known_vulnerable",
                    VersionIssue::EndOfLife => "end_of_life",
                    VersionIssue::SecurityOnly => "security_only",
                    VersionIssue::None => "none",
                },
                recommended_version: f.recommended_version.as_deref(),
                cves: f
                    .cves
                    .iter()
                    .map(|c| JsonCve {
                        id: c.id,
                        severity: c.severity.label(),
                        description: c.description,
                        fixed_in: c.fixed_in_for(effective),
                        advisory_url: c.advisory_url,
                    })
                    .chain(f.custom_cves.iter().map(|c| JsonCve {
                        id: &c.id,
                        severity: c.severity.label(),
                        description: &c.description,
                        fixed_in: c.fixed_in_for(effective),
                        advisory_url: &c.advisory_url,
                    }))
                    .collect(),
            }
        })
        .collect()
}

// ── Exit code helper ──────────────────────────────────────────────────────────

/// Return a suitable process exit code for CI using `FailOn::Any`.
/// 0 = clean, 1 = CVE found, 2 = EOL/security-only found.
pub fn exit_code(findings: &[Finding]) -> i32 {
    exit_code_for_policy(findings, FailOn::Any)
}

/// Return a process exit code according to the configured `FailOn` policy.
pub fn exit_code_for_policy(findings: &[Finding], fail_on: FailOn) -> i32 {
    let has_cve = findings.iter().any(|f| f.is_critical());
    if has_cve {
        return 1;
    }

    let has_eol = findings
        .iter()
        .any(|f| matches!(f.issue, VersionIssue::EndOfLife));
    let has_sec = findings
        .iter()
        .any(|f| matches!(f.issue, VersionIssue::SecurityOnly));

    match fail_on {
        FailOn::Any if has_eol || has_sec => 2,
        FailOn::Eol if has_eol => 2,
        FailOn::Cve | FailOn::Any | FailOn::Eol => 0,
    }
}

/// Return a process exit code for `driftwatch doctor` according to `FailOn`.
pub fn doctor_exit_code(report: &DoctorReport, fail_on: FailOn) -> i32 {
    let has_cve = report.sdk_findings.iter().any(|f| f.is_critical());
    if has_cve {
        return 1;
    }

    let has_diag_error = report
        .diagnostics
        .iter()
        .any(|d| d.severity == CheckSeverity::Error);

    match fail_on {
        FailOn::Cve => 0,
        FailOn::Eol => {
            if has_diag_error {
                1
            } else if report
                .sdk_findings
                .iter()
                .any(|f| matches!(f.issue, VersionIssue::EndOfLife))
            {
                2
            } else {
                0
            }
        }
        FailOn::Any => {
            if has_diag_error {
                1
            } else if !report.sdk_findings.is_empty() || !report.diagnostics.is_empty() {
                2
            } else {
                0
            }
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let char_count = s.chars().count();
    if char_count <= max {
        format!("{s:<max$}")
    } else {
        let tail: String = s.chars().skip(char_count.saturating_sub(max - 1)).collect();
        format!("…{tail}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use crate::scanner::DepSection;

    fn sample_finding(issue: VersionIssue) -> Finding {
        Finding {
            manifest_path: PathBuf::from("Cargo.toml"),
            crate_name: "soroban-sdk".into(),
            dep_key: "soroban-sdk".into(),
            section: DepSection::Dependencies,
            current_version: "22.0.11".into(),
            resolved_version: None,
            issue,
            cves: vec![],
            custom_cves: vec![],
            custom_min_safe: None,
            recommended_version: None,
        }
    }

    #[test]
    fn test_truncate_handles_multibyte_utf8_safely() {
        let path = "contracts/🚀-stellar-vault-very-long-directory-name/Cargo.toml";
        let out = truncate(path, 20);
        assert_eq!(out.chars().count(), 20);
        assert!(out.starts_with('…'));
    }

    #[test]
    fn test_exit_code_for_policy() {
        let sec_only = vec![sample_finding(VersionIssue::SecurityOnly)];
        assert_eq!(exit_code_for_policy(&sec_only, FailOn::Any), 2);
        assert_eq!(exit_code_for_policy(&sec_only, FailOn::Eol), 0);
        assert_eq!(exit_code_for_policy(&sec_only, FailOn::Cve), 0);

        let eol = vec![sample_finding(VersionIssue::EndOfLife)];
        assert_eq!(exit_code_for_policy(&eol, FailOn::Any), 2);
        assert_eq!(exit_code_for_policy(&eol, FailOn::Eol), 2);
        assert_eq!(exit_code_for_policy(&eol, FailOn::Cve), 0);

        let cve = vec![sample_finding(VersionIssue::KnownVulnerable {
            min_safe: "22.0.11",
        })];
        assert_eq!(exit_code_for_policy(&cve, FailOn::Any), 1);
        assert_eq!(exit_code_for_policy(&cve, FailOn::Eol), 1);
        assert_eq!(exit_code_for_policy(&cve, FailOn::Cve), 1);
    }

    #[test]
    fn test_json_includes_section_and_resolved_version() {
        let mut f = sample_finding(VersionIssue::SecurityOnly);
        f.current_version = "22".into();
        f.resolved_version = Some("22.0.11".into());
        let json = to_json_string(&[f]);
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(val[0]["section"], "dependencies");
        assert_eq!(val[0]["resolved_version"], "22.0.11");
    }
}
