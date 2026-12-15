//! Terminal reporter — formats scan findings as coloured, structured output.
//!
//! The reporter has three views:
//!   - `print_summary`: one-line-per-finding table, printed last
//!   - `print_finding`: detailed block for a single finding
//!   - `print_report`: full report driven by a findings list
//!   - `print_json`: machine-readable JSON output for CI integration

use colored::Colorize;
use serde::Serialize;

use crate::scanner::Finding;
use crate::db::versions::VersionIssue;

// ── Terminal output ───────────────────────────────────────────────────────────

pub fn print_report(findings: &[Finding], json: bool) {
    if json {
        print_json(findings);
        return;
    }

    println!();
    println!("{}", "Driftwatch — Stellar SDK Drift Scanner".bold());
    println!("{}", "─".repeat(60));

    if findings.is_empty() {
        println!("{}", "✓ No issues found. All Stellar SDKs are up to date.".green().bold());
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
        println!(
            "  {}  {:40} {:12} {}",
            severity_label,
            truncate(&f.manifest_path.to_string_lossy(), 40),
            f.crate_name,
            f.current_version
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

fn print_finding(f: &Finding) {
    let path = f.manifest_path.to_string_lossy();
    println!();
    println!("  {} {}", "→".bold(), path.dimmed());
    println!(
        "    crate:   {}  {}",
        f.crate_name.bold(),
        format!("v{}", f.current_version).yellow()
    );

    match &f.issue {
        VersionIssue::KnownVulnerable { min_safe } => {
            println!(
                "    issue:   {} (upgrade to {} or later)",
                "KNOWN VULNERABILITY".red().bold(),
                min_safe.green()
            );
        }
        VersionIssue::EndOfLife => {
            println!("    issue:   {}", "END OF LIFE — no security fixes".red().bold());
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
            cve.fixed_in.green(),
            "(available on crates.io)".dimmed()
        );
    }

    if let Some(ref rec) = f.recommended_version {
        println!("    fix:     upgrade to {} {}", rec.green().bold(), "→ run `driftwatch fix`".dimmed());
    }
}

// ── JSON output ───────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct JsonFinding<'a> {
    manifest: String,
    crate_name: &'a str,
    current_version: &'a str,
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
    let json_findings: Vec<JsonFinding> = findings
        .iter()
        .map(|f| JsonFinding {
            manifest: f.manifest_path.to_string_lossy().into_owned(),
            crate_name: &f.crate_name,
            current_version: &f.current_version,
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
                    fixed_in: c.fixed_in,
                    advisory_url: c.advisory_url,
                })
                .collect(),
        })
        .collect();

    println!("{}", serde_json::to_string_pretty(&json_findings).unwrap());
}

// ── Exit code helper ──────────────────────────────────────────────────────────

/// Return a suitable process exit code for CI.
/// 0 = clean, 1 = CVE found, 2 = EOL/security-only found.
pub fn exit_code(findings: &[Finding]) -> i32 {
    if findings.iter().any(|f| f.is_critical()) {
        1
    } else if findings.iter().any(|f| f.is_actionable()) {
        2
    } else {
        0
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        format!("{:<width$}", s, width = max)
    } else {
        format!("…{}", &s[s.len().saturating_sub(max - 1)..])
    }
}
