use std::path::{Path, PathBuf};
use std::process;

use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::Colorize;

use driftwatch::{db, fixer, reporter, scanner};

// ── CLI definition ────────────────────────────────────────────────────────────

/// Driftwatch — Stellar/Soroban SDK drift scanner.
///
/// Scans Cargo.toml files for outdated or vulnerable Stellar SDK versions,
/// surfaces CVEs, and optionally applies patch-level fixes in place.
#[derive(Parser)]
#[command(
    name = "driftwatch",
    version,
    about = "Stellar/Soroban SDK drift scanner",
    long_about = "Scans a Rust workspace for outdated or vulnerable Stellar/Soroban SDK \
                  versions. Surfaces CVEs, end-of-life crates, and security-only support \
                  status. Optionally applies safe patch-level upgrades in place.",
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a workspace for SDK drift and known vulnerabilities.
    ///
    /// Exits with code 0 if clean, 1 if CVEs found, 2 if EOL/security-only found.
    /// Use --json for machine-readable output suitable for CI scripts.
    Scan {
        /// Path to scan (defaults to current directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output findings as JSON instead of coloured terminal output.
        #[arg(long, short)]
        json: bool,

        /// Exit 0 even if issues are found (useful when scan is informational only).
        #[arg(long)]
        no_exit_code: bool,
    },

    /// Apply patch-level fixes for known CVEs.
    ///
    /// Only upgrades within the same major version. Major-version bumps
    /// (e.g. soroban-sdk v22 → v30) are shown as suggestions but never
    /// applied automatically because they may require code changes.
    Fix {
        /// Path to fix (defaults to current directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Show what would be changed without writing files.
        #[arg(long, short = 'n')]
        dry_run: bool,
    },

    /// Show the built-in version matrix and known CVEs.
    Matrix,

    /// Show all CVEs tracked by this version of Driftwatch.
    Cves,
}

// ── Entry point ───────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            json,
            no_exit_code,
        } => {
            cmd_scan(&path, json, no_exit_code)?;
        }
        Commands::Fix { path, dry_run } => {
            cmd_fix(&path, dry_run)?;
        }
        Commands::Matrix => {
            cmd_matrix();
        }
        Commands::Cves => {
            cmd_cves();
        }
    }

    Ok(())
}

// ── Command implementations ───────────────────────────────────────────────────

fn cmd_scan(path: &Path, json: bool, no_exit_code: bool) -> Result<()> {
    if !json {
        println!("{}", format!("Scanning {}…", path.display()).dimmed());
    }

    let findings = scanner::scan(path)?;
    reporter::print_report(&findings, json);

    if !no_exit_code {
        let code = reporter::exit_code(&findings);
        if code != 0 {
            process::exit(code);
        }
    }

    Ok(())
}

fn cmd_fix(path: &Path, dry_run: bool) -> Result<()> {
    println!("{}", format!("Scanning {}…", path.display()).dimmed());
    let findings = scanner::scan(path)?;

    let actionable: Vec<_> = findings
        .iter()
        .filter(|f| f.recommended_version.is_some())
        .collect();

    if actionable.is_empty() {
        println!("{}", "✓ Nothing to fix.".green());
        return Ok(());
    }

    println!(
        "  {} finding(s) with available fixes.",
        actionable.len().to_string().yellow().bold()
    );
    if dry_run {
        println!(
            "{}",
            "  Running in dry-run mode — no files will be modified.\n".dimmed()
        );
    }

    let summary = fixer::apply_fixes_detailed(&findings, dry_run)?;

    if !dry_run {
        println!();
        if summary.files_modified > 0 {
            println!(
                "{}",
                format!(
                    "✓ Fixed {} dependency(s) across {} file(s). Run `cargo build` to verify.",
                    summary.deps_fixed, summary.files_modified
                )
                .green()
            );
        } else {
            println!("{}", "No files were modified.".yellow());
        }
        if summary.deps_skipped_major > 0 {
            println!(
                "{}",
                format!(
                    "  {} major-version upgrade(s) skipped — apply manually.",
                    summary.deps_skipped_major
                )
                .dimmed()
            );
        }
    }

    Ok(())
}

fn cmd_matrix() {
    use db::versions::{SupportStatus, SDK_MATRIX};

    println!();
    println!("{}", "Driftwatch — Stellar SDK Version Matrix".bold());
    println!("{}", "─".repeat(70));
    println!(
        "  {:20} {:6} {:10} {:12} {:8}  {}",
        "crate".dimmed(),
        "major".dimmed(),
        "status".dimmed(),
        "protocol".dimmed(),
        "cli".dimmed(),
        "min safe patch".dimmed()
    );
    println!("{}", "─".repeat(70));

    for entry in SDK_MATRIX {
        let status_colored = match entry.status {
            SupportStatus::Current => "current".green().bold(),
            SupportStatus::SecurityOnly => "sec-only".yellow().bold(),
            SupportStatus::EndOfLife => "eol".red().bold(),
        };

        let cli = entry
            .paired_cli_major
            .map(|v| format!("v{v}"))
            .unwrap_or_else(|| "—".into());

        let min_safe = entry.min_safe_patch.unwrap_or("—");

        println!(
            "  {:20} {:6} {:20} proto-{:<8} {:8}  {}",
            entry.crate_name,
            format!("v{}", entry.major),
            status_colored,
            entry.protocol,
            cli,
            min_safe
        );
    }

    println!();
    println!(
        "  Source: {}",
        "https://github.com/stellar/rs-soroban-sdk/releases".dimmed()
    );
    println!();
}

fn cmd_cves() {
    use db::cves::CVE_DATABASE;

    println!();
    println!("{}", "Driftwatch — Tracked CVEs".bold());
    println!("{}", "─".repeat(70));

    if CVE_DATABASE.is_empty() {
        println!("  No CVEs tracked in this version.");
        return;
    }

    for cve in CVE_DATABASE {
        println!();
        println!(
            "  {} [{}]",
            cve.id.red().bold(),
            cve.severity.label().yellow()
        );
        println!("  crate:    {}", cve.crate_name.bold());
        let ranges = cve
            .affected_ranges
            .iter()
            .map(|r| r.range)
            .collect::<Vec<_>>()
            .join(", ");
        println!("  affected: {}", ranges);
        println!("  fixed in: {}", cve.fixed_in.green());
        println!("  {}", cve.description);
        println!("  {}", cve.advisory_url.dimmed());
    }
    println!();
}
